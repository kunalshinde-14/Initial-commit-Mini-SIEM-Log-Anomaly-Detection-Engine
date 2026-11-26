---
name: log-generator
description: Generates realistic Linux auth.log and Nginx access.log test datasets with embedded attack patterns. Use when creating or refreshing sample logs.
---
# Sample Log Rules
- Write to `sample_logs/auth.log` and `sample_logs/nginx_access.log`.
- Include ~40 normal baseline lines + embedded attack bursts:
  1. SSH brute force: 10 failed logins from one IP within 45 seconds.
  2. Credential stuffing: failed SSH logins across 6 distinct usernames from one IP.
  3. Web attacks: `UNION SELECT`, `' OR 1=1`, and `../../etc/passwd` in Nginx request paths.
