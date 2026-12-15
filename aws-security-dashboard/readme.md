# AWS IAM Security Audit Dashboard

A serverless AWS security auditing application that scans IAM users and displays MFA compliance through a web dashboard.

## Features

- Audits AWS IAM users
- Checks MFA status
- Serverless architecture
- Public API endpoint using API Gateway
- Static dashboard hosted in Amazon S3

## Architecture

S3 Static Website → API Gateway → Lambda → IAM

## Technologies Used

- AWS IAM
- AWS Lambda
- Amazon API Gateway
- Amazon S3
- Python
- JavaScript

## Dashboard

## API Example

```json
[
  {
    "username": "audit-admin",
    "mfa_enabled": false
  }
]
```

## What I Learned

- IAM roles and policies
- Lambda functions
- API Gateway integrations
- CORS configuration
- S3 static website hosting
- Serverless application design 

## Time Spent

- Small project took ~1 hour 
- First intergration with AWS
