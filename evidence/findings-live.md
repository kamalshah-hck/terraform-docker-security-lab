# Lab 2 Live Assessment Findings

Account 8954••••1107, region ap-southeast-2, instance i-0db92bf1bc15f20bf, public IP 16.179.30.39, operator CIDR 3.26.73.60/32.

| # | Check | Result | Evidence |
|---|-------|--------|----------|
| 1 | HTTP GET / returns 200 ok | PASS | HTTP/1.0 200 OK |
| 2 | HTTP GET /info secret_configured true | PASS | secret reported as boolean only |
| 3 | HTTP GET /health returns 200 | PASS | HTTP/1.0 200 OK |
| 4 | CSP header | PASS | default-src none + frame-ancestors none |
| 5 | X-Content-Type-Options nosniff | PASS |  |
| 6 | X-Frame-Options DENY | PASS |  |
| 7 | No secret value in HTTP responses | PASS | no 64-hex secret token in /, /info, /health bodies |
| 8 | SSH port 22 not reachable | PASS | TCP 22 connect failed as expected |
| 9 | Instance running t3.micro monitoring | PASS | i-0db92bf1bc15f20bf t3.micro monitoring=enabled |
| 10 | IMDSv2 required | PASS | {'State': 'applied', 'HttpTokens': 'required', 'HttpPutResponseHopLimit': 1, 'HttpEndpoint': 'enabled', 'HttpProtocolIpv6': 'disabled', 'InstanceMetadataTags': 'disabled'} |
| 11 | Root EBS encrypted gp3 | PASS | vol-0a41f2e55e1c58f39 encrypted=True type=gp3 size=8GiB |
| 12 | SG ingress 8080 operator /32 only, no SSH | PASS | [(8080, ['3.26.73.60/32'])] |
| 13 | SG egress restricted 443 + DNS | PASS | [(53, 'udp', ['172.31.0.0/16']), (443, 'tcp', ['0.0.0.0/0'])] |
| 14 | IAM policy logs-only own log group | PASS | actions=['logs:CreateLogStream', 'logs:PutLogEvents'] resources=['arn:aws:logs:ap-southeast-2:8954••••1107:log-group:/tf-docker-lab/app:*'] |
| 15 | Log group exists retention 14 | PASS | /tf-docker-lab/app retention=14 |
| 16 | CloudWatch app log events present | PASS | 10 events incl startup + requests |
| 17 | Container hardening flags in deployed user_data | PASS | all flags present in rendered user_data whose SHA1 matches state hash f5efc4468d04e02f00c666e653a5ef93e2a24f30; direct docker inspect unavailable by design (no SSH/SSM) |
| 18 | Dockerfile non-root + healthcheck | PASS | USER appuser |
| 19 | Instance tags Lab/Project | PASS | {'DoNotTouch': 'sentinel-nhi-resources-are-separate', 'ManagedBy': 'terraform', 'Owner': 'kamal-lab', 'Name': 'tf-docker-lab-app', 'Project': 'secure-terraform-docker-lab', 'Lab': 'tf-docker-lab'} |

Evidence files: curl-root.txt, curl-info.txt, curl-health.txt, describe-instances.json, describe-volumes.json, describe-security-groups.json, iam-get-role.json, iam-get-role-policy.json, iam-instance-profile.json, describe-log-groups.json, log-events.json, console-output.txt, terraform-show.json, terraform-outputs.json, plus console PDFs (EC2, security group, IAM policy, CloudWatch).

Notes: APP_SECRET was generated on-instance via openssl and never printed; /info exposes only secret_configured boolean. Container hardening verified from deployed user_data in Terraform state plus live HTTP/log behavior; no SSH/SSM shell exists by design for direct docker inspect.
