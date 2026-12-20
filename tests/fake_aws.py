"""Test fixture: a moto-backed AWS account with one compromised-looking EC2
instance, plus canned answers for the few APIs moto does not implement."""

import datetime as dt
import json

import boto3

REGION = "us-east-1"
OTHER_REGION = "eu-west-1"
ATTACKER_IP = "203.0.113.50"


def _now():
    return dt.datetime.now(dt.timezone.utc)


def ct_event(name, username, source, ip, region, minutes_ago, extra=None, error=None,
             resources=None, identity_type="AssumedRole"):
    when = _now() - dt.timedelta(minutes=minutes_ago)
    detail = {"eventVersion": "1.08", "eventName": name, "eventSource": source,
              "awsRegion": region, "sourceIPAddress": ip, "userAgent": "aws-cli/2.15",
              "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
              "userIdentity": {"type": identity_type,
                               "arn": "arn:aws:sts::123456789012:assumed-role/web-role/%s" % username,
                               "accessKeyId": "ASIAABCDEFGHIJKLMNOP"}}
    if error:
        detail["errorCode"] = error
    detail.update(extra or {})
    return {"EventId": "%s-%s-%s-%d" % (name, username, region, minutes_ago), "EventName": name,
            "EventTime": when, "EventSource": source, "Username": username,
            "Resources": resources or [], "CloudTrailEvent": json.dumps(detail),
            "ReadOnly": "true" if name.startswith(("Get", "List", "Describe")) else "false",
            "AccessKeyId": "ASIAABCDEFGHIJKLMNOP"}


class Fakes:
    """before-call handler (registered last) answering unimplemented APIs."""

    def __init__(self, instance_id):
        self.iid = instance_id
        self.calls = []

    def lookup_events(self, region, attrs):
        key, value = attrs[0]["AttributeKey"], attrs[0]["AttributeValue"]
        evs = []
        if key == "Username" and value == self.iid:
            if region == REGION:
                evs.append(ct_event("GetCallerIdentity", self.iid, "sts.amazonaws.com",
                                    ATTACKER_IP, REGION, 120))
                for n, svc in enumerate(["s3", "iam", "ec2", "lambda", "secretsmanager", "rds"]):
                    evs.append(ct_event("List" + svc.capitalize(), self.iid,
                                        "%s.amazonaws.com" % svc, ATTACKER_IP, REGION, 100 - n))
                evs.append(ct_event("CreateUser", self.iid, "iam.amazonaws.com", ATTACKER_IP,
                                    REGION, 90, error="AccessDenied"))
                evs.append(ct_event("DescribeInstances", self.iid, "ec2.amazonaws.com",
                                    "10.0.1.10", REGION, 300))
            if region == OTHER_REGION:
                evs.append(ct_event("RunInstances", self.iid, "ec2.amazonaws.com", ATTACKER_IP,
                                    OTHER_REGION, 80, extra={"requestParameters": {
                                        "instanceType": "p4d.24xlarge"}}))
        if key == "EventName" and value == "StopLogging" and region == REGION:
            evs.append(ct_event("StopLogging", "admin", "cloudtrail.amazonaws.com", ATTACKER_IP,
                                REGION, 70))
        if key == "EventName" and value == "ConsoleLogin" and region == REGION:
            evs.append(ct_event("ConsoleLogin", "bob", "signin.amazonaws.com", "198.51.100.7",
                                REGION, 200, identity_type="IAMUser", extra={
                                    "responseElements": {"ConsoleLogin": "Success"},
                                    "additionalEventData": {"MFAUsed": "No"}}))
        if key == "EventName" and value == "AuthorizeSecurityGroupIngress" and region == REGION:
            evs.append(ct_event("AuthorizeSecurityGroupIngress", "admin", "ec2.amazonaws.com",
                                ATTACKER_IP, REGION, 60, extra={"requestParameters": {
                                    "ipPermissions": {"items": [{"ipRanges": {"items": [
                                        {"cidrIp": "0.0.0.0/0"}]}}]}}}))
        return {"Events": evs}

    def remember(self, params, context=None, **kwargs):
        """before-parameter-build: keep the API parameters for __call__."""
        if context is not None:
            context["fake_params"] = dict(params)

    def __call__(self, model, params, context=None, **kwargs):
        params = (context or {}).get("fake_params", {})
        service = model.service_model.service_name
        op = model.name
        region = (context or {}).get("client_region")
        self.calls.append((service, op))
        if service == "cloudtrail" and op == "LookupEvents":
            return _resp(self.lookup_events(region, params["LookupAttributes"]))
        if service == "cloudtrail" and op == "ListEventDataStores":
            return _resp({"EventDataStores": []})
        if service == "inspector2" and op == "BatchGetAccountStatus":
            return _resp({"accounts": [{"accountId": "123456789012",
                                        "resourceState": {"ec2": {"status": "ENABLED"}}}],
                          "failedAccounts": []})
        if service == "inspector2" and op == "ListFindings":
            crit = params.get("filterCriteria", {})
            if "resourceId" in crit:
                return _resp({"findings": [_inspector(self.iid, "CVE-2024-6387", "CRITICAL",
                                                      "YES", "vpc-x")]})
            return _resp({"findings": [_inspector("i-0bbbbbbbbbbbbbbbb", "CVE-2023-4863",
                                                  "CRITICAL", "YES", NEIGHBOUR_VPC[0])]})
        if service == "ec2" and op == "GetConsoleScreenshot":
            return _resp({"InstanceId": self.iid, "ImageData": "aGVsbG8="})
        if service == "route53resolver" and op == "ListResolverQueryLogConfigAssociations":
            return _resp({"ResolverQueryLogConfigAssociations": [], "TotalCount": 0})
        if service == "ssm" and op in ("DescribeInstancePatchStates",):
            return _resp({"InstancePatchStates": [{"InstanceId": self.iid, "MissingCount": 4,
                                                   "FailedCount": 1, "Operation": "Scan"}]})
        if service == "ssm" and op == "DescribeInstancePatches":
            return _resp({"Patches": [{"Title": "openssh", "KBId": "openssh", "Severity": "Critical",
                                       "State": "Missing", "CVEIds": "CVE-2024-6387"}]})
        if service == "ssm" and op == "DescribeInstanceInformation":
            return _resp({"InstanceInformationList": [{"InstanceId": self.iid}]})
        if service == "ssm" and op == "ListComplianceItems":
            return _resp({"ComplianceItems": []})
        if service == "ssm" and op == "ListInventoryEntries":
            return _resp({"Entries": [{"Name": "openssh-server", "Version": "8.9"}],
                          "InstanceId": self.iid, "TypeName": "AWS:Application"})
        if service == "guardduty" and op == "ListFindings":
            return _resp({"FindingIds": ["f1"]})
        if service == "guardduty" and op == "GetFindings":
            return _resp({"Findings": [{
                "Id": "f1", "Type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
                "Title": "Credentials for instance role used from external IP", "Severity": 8,
                "AccountId": "123456789012", "Arn": "arn:x", "CreatedAt": "2026-01-01T00:00:00.000Z",
                "Description": "d", "Partition": "aws", "Region": REGION, "SchemaVersion": "2.0",
                "UpdatedAt": "2026-01-01T00:00:00.000Z", "Resource": {
                    "ResourceType": "AccessKey", "AccessKeyDetails": {"UserName": "web-role"}},
                "Service": {"Count": 3, "EventFirstSeen": "2026-01-01T00:00:00.000Z",
                            "EventLastSeen": "2026-01-01T01:00:00.000Z", "Archived": False,
                            "Action": {"AwsApiCallAction": {"RemoteIpDetails": {
                                "IpAddressV4": ATTACKER_IP}}}}}]})
        return None

NEIGHBOUR_VPC = [None]


def _inspector(iid, cve, sev, exploit, vpc):
    return {"findingArn": "arn:aws:inspector2:%s:123456789012:finding/%s-%s" % (REGION, iid, cve),
            "awsAccountId": "123456789012", "type": "PACKAGE_VULNERABILITY", "description": "d",
            "title": cve, "severity": sev, "status": "ACTIVE", "exploitAvailable": exploit,
            "inspectorScore": 9.8, "firstObservedAt": _now(), "lastObservedAt": _now(),
            "remediation": {}, "resources": [{"type": "AWS_EC2_INSTANCE", "id": iid,
                                              "details": {"awsEc2Instance": {
                                                  "vpcId": vpc, "ipV4Addresses": ["10.0.1.20"]}}}],
            "packageVulnerabilityDetails": {"vulnerabilityId": cve, "source": "NVD",
                                            "vulnerablePackages": [{"name": "openssh",
                                                                    "version": "8.9",
                                                                    "fixedInVersion": "9.8"}]}}


def _resp(parsed):
    parsed.setdefault("ResponseMetadata", {"HTTPStatusCode": 200})
    return (_FakeHttp(), parsed)


class _FakeHttp:
    status_code = 200
    headers = {}


def build_account():
    """Creates the moto resources. Call inside mock_aws()."""
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    NEIGHBOUR_VPC[0] = vpc
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    iam = boto3.client("iam", region_name=REGION)
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                 "Principal": {"Service": "ec2.amazonaws.com"}}]}))
    iam.put_role_policy(RoleName="web-role", PolicyName="s3", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*",
                                                 "Resource": "*"}]}))
    iam.create_instance_profile(InstanceProfileName="web-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="web-profile", RoleName="web-role")
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                             SubnetId=subnet, SecurityGroupIds=[sg],
                             PrivateIpAddress="10.0.1.10", UserData="#!/bin/bash\necho hi",
                             IamInstanceProfile={"Name": "web-profile"},
                             BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                                                   "Ebs": {"VolumeSize": 8}}])["Instances"][0]
    iid = inst["InstanceId"]
    eni = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
    logs = boto3.client("logs", region_name=REGION)
    logs.create_log_group(logGroupName="vpc-flow")
    logs.create_log_stream(logGroupName="vpc-flow", logStreamName="%s-all" % eni)
    now_ms = int(_now().timestamp() * 1000)
    logs.put_log_events(logGroupName="vpc-flow", logStreamName="%s-all" % eni, logEvents=[
        {"timestamp": now_ms - 60000 * i,
         "message": "2 123456789012 %s 10.0.1.10 %s 443 50000 6 10 840 0 0 ACCEPT OK"
                    % (eni, ATTACKER_IP)} for i in range(5, 0, -1)])
    ec2.create_flow_logs(ResourceIds=[vpc], ResourceType="VPC", TrafficType="ALL",
                         LogGroupName="vpc-flow",
                         DeliverLogsPermissionArn="arn:aws:iam::123456789012:role/flow")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="evidence", ObjectLockEnabledForBucket=True)
    s3.put_object_lock_configuration(Bucket="evidence", ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}})
    gd = boto3.client("guardduty", region_name=REGION)
    gd.create_detector(Enable=True)
    return {"instance_id": iid, "vpc": vpc, "subnet": subnet, "sg": sg, "eni": eni}
