import boto3
import json

iam = boto3.client('iam')

def lambda_handler(event, context):

    users = iam.list_users()['Users']

    audit_results = []

    for user in users:

        username = user['UserName']

        mfa_devices = iam.list_mfa_devices(
            UserName=username
        )['MFADevices']

        audit_results.append({
            "username": username,
            "mfa_enabled": len(mfa_devices) > 0
        })

    return {
        "statusCode": 200,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": json.dumps(audit_results)
    }