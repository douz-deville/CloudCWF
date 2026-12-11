# Lab Report: Console Siege
**Category:** Security Operations / SIEM Investigation  
**Platform:** Elastic Stack (ELK)  
**Log Source:** AWS CloudTrail  
**Investigation Focus:** Failed AWS Console Login Attempts

---

## 1. Lab Overview

As part of the security team at Secure-Corp, I was tasked with investigating suspicious authentication activities within an AWS environment.

The primary objective of this lab was to identify multiple failed AWS Management Console login attempts by analyzing AWS CloudTrail events through an Elastic-based SIEM solution.

During this investigation, I used Kibana Discover and KQL (Kibana Query Language) to progressively filter CloudTrail events, isolate IAM user activities, and identify failed console authentication attempts.

## 2. Investigation Objectives

My investigation focused on the following objectives:

- Identify and explore AWS CloudTrail events collected by the SIEM.
- Isolate activities associated with IAM users.
- Identify authentication events with failed outcomes.
- Specifically investigate failed AWS Management Console login attempts.
- Determine the number of failed login events recorded in the available logs.

## 3. Security Context

### 3.1. What is AWS CloudTrail?

AWS CloudTrail is an AWS service that records activities performed within an AWS account.

It captures information about API calls and other account activities, including:

- Event timestamps.
- User identities.
- Event names and sources.
- Source IP addresses.
- AWS resources involved.
- Authentication and authorization outcomes, where available.

These records provide valuable visibility into activities performed within an AWS environment and help security teams investigate suspicious behavior.

### 3.2. Why Monitoring Failed Login Attempts Matters

Monitoring failed authentication attempts is important for several security reasons:

- **Security Monitoring:** Helps identify unusual authentication patterns and suspicious access attempts.
- **Early Threat Detection:** Repeated failed login attempts may indicate brute-force attacks or password-guessing activities.
- **Access Control:** Helps identify attempts to access AWS accounts using unauthorized credentials.
- **Incident Response:** Provides useful evidence for investigating potential account compromise.

However, failed login events alone do not confirm a brute-force attack. Additional investigation is necessary to establish whether the activity is malicious.

## 4. Investigation Environment

To perform this investigation, I was provided with access to an Elastic SIEM environment through the lab platform.

The environment included:

- SIEM platform: Elastic Stack (ELK).
- Investigation interface: Kibana Discover.
- Log source: AWS CloudTrail.
- Query language: KQL.

AWS CloudTrail was enabled and configured to collect account activity logs.

## 5. Investigation Methodology

### Step 1 — Accessing the SIEM Environment

I started the investigation by accessing the SIEM solution through the URL provided by the lab platform.

I authenticated using the credentials supplied to me.

![SIEM Login](images/0.png)

### Step 2 — Navigating to Discover

After successfully logging in, I navigated to:

**Analytics → Discover**

I selected the available data view to explore the events collected by the SIEM.

Discover allowed me to inspect available logs, examine individual events, and build queries to narrow down my investigation.

![Navigating to Discover](images/1.png)

### Step 3 — Identifying AWS CloudTrail Events

I began by narrowing my investigation to AWS CloudTrail events.

To achieve this, I used the following KQL query:

```kql
event.dataset: aws.cloudtrail
```

This query filtered the available events and returned records associated with the AWS CloudTrail dataset.

I prioritized these logs because CloudTrail provides visibility into activities performed within the AWS environment, including user actions and authentication-related events.

![CloudTrail Events](images/2.png)

### Step 4 — Isolating IAM User Activities

After identifying CloudTrail events, I decided to focus on activities associated with IAM users.

I refined my previous query by adding a condition on the identity type:

```kql
event.dataset: aws.cloudtrail AND aws.cloudtrail.user_identity.type: IAMUser
```

This allowed me to isolate CloudTrail events associated with IAM users, excluding events associated with other identity types, such as assumed roles or the AWS root account.

I chose this approach to narrow the investigation to activities performed under IAM user identities.

![IAM User Activity](images/3.png)

### Step 5 — Identifying Failed Authentication Events

Having isolated IAM user activities, I proceeded to investigate events associated with failed outcomes.

I added another condition to my query:

```kql
event.dataset: aws.cloudtrail AND aws.cloudtrail.user_identity.type: IAMUser AND event.outcome: "failure"
```

This additional filter allowed me to identify events recorded with a failure outcome.

I focused on these events because repeated authentication failures can be an indicator of suspicious activity, including potential brute-force attempts.

![Failed Authentication Events](images/4.png)

### Step 6 — Isolating Failed Console Login Attempts

To make the investigation more specific, I decided to focus exclusively on failed AWS Management Console login attempts.

I refined my query once again by filtering on the `event.action` field:

```kql
event.dataset: aws.cloudtrail AND aws.cloudtrail.user_identity.type: IAMUser AND event.outcome: "failure" AND event.action: "ConsoleLogin"
```

This query allowed me to isolate failed ConsoleLogin activities associated with IAM users.

After reviewing the resulting events in Discover, I identified a total of **34 failed console login events** within the available investigation dataset and selected time range.

![Failed Console Login Attempts](images/5.png)

---

## 6. Investigation Findings

The investigation produced the following findings:

| Investigation stage | Observation |
|---|---|
| Initial data source | AWS CloudTrail |
| Identity type investigated | IAMUser |
| Outcome investigated | Failure |
| Specific activity | ConsoleLogin |
| Failed login events identified | 34 |

The final query successfully isolated 34 failed console login events associated with IAM users.

These events represent potential indicators of suspicious authentication activity.

However, the number of failed events alone is insufficient to confirm a brute-force attack.

Further investigation would require examining:

- Source IP addresses associated with the failed attempts.
- Usernames targeted by the attempts.
- Timestamps and frequency of the events.
- Whether multiple accounts were targeted from the same IP address.
- Whether successful login events occurred after repeated failures.

## 7. Conclusion

Through this investigation, I successfully used Elastic Discover and KQL to analyze AWS CloudTrail logs and identify failed AWS Management Console login attempts.

By progressively refining my queries, I moved from examining general CloudTrail activity to isolating IAM user events, filtering failed outcomes, and finally identifying specific ConsoleLogin failures.

The investigation revealed 34 failed console login events in the available dataset.

Although these findings do not independently confirm a brute-force attack, they provide a starting point for further investigation into potentially suspicious authentication behavior.

## 8. Lessons Learned

During this lab, I strengthened my understanding of:

- Navigating and exploring an Elastic SIEM environment.
- Understanding the role of AWS CloudTrail in security monitoring.
- Exploring event fields and identifying relevant information.
- Using KQL to progressively filter security events.
- Investigating authentication failures and recognizing potential indicators of brute-force activity.

This lab also reinforced the importance of correlating multiple event attributes rather than relying on a single indicator when investigating potential security incidents.