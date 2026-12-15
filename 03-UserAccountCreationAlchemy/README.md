# Lab Report: User Account Creation Alchemy

**Category:** Security Operations / SIEM Investigation  
**Platform:** Elastic Stack (ELK)  
**Log Source:** AWS CloudTrail  
**Investigation Focus:** Suspicious IAM User Creation Activities

---

## 1. Lab Overview

As part of the security team at Secure-Corp, I was tasked with detecting and investigating suspicious IAM user creation activities within an enterprise AWS environment.

The primary objective of this challenge was to identify potentially unauthorized or anomalous user creation events by analyzing AWS CloudTrail logs through an Elastic-based SIEM solution.

During this investigation, I used Kibana Discover and KQL (Kibana Query Language) to progressively filter CloudTrail events, isolate activities performed by IAM users, and identify API calls associated with the `CreateUser` action.

The investigation also focused on analyzing request parameters to identify newly created accounts and determine whether the activities could represent legitimate administrative operations or potential persistence mechanisms used by adversaries.

## 2. Investigation Objectives

My investigation focused on the following objectives:

- Identify and explore AWS CloudTrail events collected by the SIEM.
- Isolate activities performed by IAM users.
- Filter logs to identify IAM user creation events (`CreateUser`).
- Inspect request parameters to identify the usernames associated with creation requests.
- Determine whether the observed activities could be legitimate or potentially malicious.
- Identify suspicious account creation patterns that could indicate unauthorized access or persistence attempts.

## 3. Security Context

### 3.1. What Is AWS CloudTrail?

AWS CloudTrail is an AWS service that records API calls and account activities performed within an AWS environment.

It captures essential forensic details, including:

- Event timestamps.
- User identities (`IAMUser`, assumed roles, root account).
- Event names and actions (`CreateUser`, `DeleteUser`, `AttachUserPolicy`, etc.).
- Source IP addresses.
- Request parameters and response elements.
- Authentication and authorization outcomes.

These logs provide critical visibility into administrative activities and help security analysts monitor changes to AWS resources and identity configurations.

### 3.2. Why Monitoring Suspicious User Creation Activity Matters

Monitoring suspicious IAM user creation activity is essential for several security and governance reasons:

- **Security Monitoring:** Detects unauthorized or malicious account creation that could provide attackers with access to systems, sensitive data, or AWS resources.
- **Access Control:** Ensures that user accounts are created by authorized personnel and comply with organizational identity management policies.
- **Compliance:** Supports regulatory compliance requirements by maintaining an auditable record of identity creation and access management activities.
- **Data Protection:** Helps prevent unauthorized accounts from gaining access to sensitive information and critical resources.
- **Operational Continuity:** Prevents unauthorized modifications to the organization's identity infrastructure.
- **Incident Response:** Provides forensic evidence that helps security teams investigate suspicious account creation and potential persistence mechanisms.

## 4. Investigation Environment

To perform this investigation, I was provided with access to an Elastic SIEM environment through the lab platform.

The environment included:

- **SIEM Platform:** Elastic Stack (ELK).
- **Investigation Interface:** Kibana Discover.
- **Log Source:** AWS CloudTrail.
- **Query Language:** KQL.

AWS CloudTrail was enabled and configured to log API activities across the AWS account.

## 5. Investigation Methodology

### Step 1 — Accessing the SIEM Environment

I began the investigation by accessing the SIEM solution through the URL provided by the lab platform.

I authenticated using the credentials supplied for the mission.

![Elastic SIEM login page displaying the authentication interface used to access the CloudTrail investigation environment.](images/0.png)

### Step 2 — Navigating to Discover

After logging in, I navigated to:

**Analytics → Discover**

I selected the appropriate Data View to inspect the ingested CloudTrail events and build targeted KQL queries.

![Kibana interface showing the navigation to Analytics and Discover, where AWS CloudTrail events can be explored.](images/1.png)

### Step 3 — Identifying AWS CloudTrail Events

I started by narrowing the log dataset to focus exclusively on AWS CloudTrail events.

To achieve this, I executed the following KQL query:

```kql
event.dataset: aws.cloudtrail
```

This query filtered out unrelated telemetry and returned records specific to AWS CloudTrail, providing visibility into API calls and identity-related activities within the AWS account.

![Kibana Discover displaying the KQL query used to filter events belonging to the AWS CloudTrail dataset.](images/2.png)

### Step 4 — Understanding CloudTrail Event Data

CloudTrail logs contain detailed records of activities performed within an AWS environment.

These records include information such as:

- Event timestamps.
- Event sources and names.
- User identities.
- Resource information.
- Request parameters.
- API execution outcomes.

Security investigation teams analyze these records to understand administrative activities, identify suspicious behavior, and reconstruct potentially malicious operations.

### Step 5 — Prioritizing IAMUser Activities

The next step involved narrowing the investigation to activities specifically associated with IAM users.

By isolating IAMUser activity, I could focus on actions performed under IAM user identities rather than other identity types, such as assumed roles or root accounts.

I refined my query as follows:

```kql
event.dataset: aws.cloudtrail AND aws.cloudtrail.user_identity.type: IAMUser
```

This query allowed me to isolate events initiated under IAM user identities.

**Note:** The resulting data may include both legitimate and potentially malicious activities. The identity type alone does not establish whether an action is authorized.

![Kibana Discover showing the refined KQL query used to isolate AWS CloudTrail events associated with IAMUser identities.](images/3.png)

### Step 6 — Investigating CreateUser Activities

The next step was to identify events associated with the `CreateUser` API action.

Creating an IAM user is a sensitive administrative operation because newly created accounts may subsequently be granted permissions and used to access AWS resources.

I updated my KQL query as follows:

```kql
event.dataset: aws.cloudtrail AND aws.cloudtrail.user_identity.type: IAMUser AND event.action: "CreateUser"
```

This query isolated IAM user creation API calls initiated by IAM user identities.

However, the presence of a `CreateUser` event alone may not be sufficient to conclusively establish that an account was successfully created.

To investigate further, I examined the following field:

```text
aws.cloudtrail.flattened.request_parameters
```

This field contains the parameters associated with the API request, including the username specified in the user creation operation.

By inspecting these parameters, I could identify the account targeted by the creation request.

These activities are particularly important to monitor because adversaries may attempt to create additional IAM accounts as a persistence mechanism after compromising an AWS environment.

![Kibana Discover displaying CreateUser API events and the associated request parameters used to investigate IAM user creation activities.](images/4.png)

## 6. Investigation Findings

The investigation produced the following findings:

| Investigation Stage | Observation |
|---|---|
| Initial data source | AWS CloudTrail |
| Identity type investigated | IAMUser |
| Specific activity | CreateUser |
| Key forensic field | `aws.cloudtrail.flattened.request_parameters` |
| Main investigation objective | Identify newly created IAM accounts |

Filtering for `CreateUser` actions isolated API requests associated with IAM user creation.

By inspecting `aws.cloudtrail.flattened.request_parameters`, I could identify the usernames specified in the creation requests.

However, detecting a `CreateUser` event does not automatically establish whether the operation was successful or malicious.

Further validation requires:

1. **Inspecting request parameters:** Examine `aws.cloudtrail.flattened.request_parameters` to identify the username targeted by the creation request.
2. **Identifying the initiator:** Inspect `aws.cloudtrail.user_identity.user_name` to determine which IAM user initiated the operation.
3. **Verifying the outcome:** Examine `event.outcome` to determine whether the API operation succeeded, where this field is available.
4. **Performing User Behavior Analytics (UBA):** Review the initiating user's historical activities and behavioral patterns to identify anomalies.
5. **Correlating contextual information:** Cross-reference source IP addresses, geolocation, timestamps, and authorized administrative activities.
6. **Reviewing subsequent actions:** Investigate whether the newly created account received permissions, access keys, or other privileges that could indicate an attempt to establish persistence.

## 7. Conclusion

Through this investigation, I used Elastic Discover and KQL to detect and isolate IAM user creation activities within AWS CloudTrail logs.

By progressively refining my queries from general CloudTrail events to IAM user activities and finally to `CreateUser` API calls, I established a structured methodology for investigating account creation operations.

Inspecting `aws.cloudtrail.flattened.request_parameters` provides additional forensic context by revealing the username specified in the creation request.

Combining this analysis with User Behavior Analytics (UBA), IP correlation, administrator allowlisting, and the investigation of subsequent IAM activities enables security teams to identify unauthorized account creation and potential persistence mechanisms within AWS environments.

## 8. Lessons Learned

During this lab, I strengthened my understanding of:

- Investigating AWS IAM identity lifecycle events using AWS CloudTrail logs in Elastic SIEM.
- Constructing progressive KQL queries to isolate specific API actions (`CreateUser`).
- Understanding how IAM user identities are represented in CloudTrail events.
- Analyzing `aws.cloudtrail.flattened.request_parameters` to identify usernames associated with account creation requests.
- Distinguishing between API requests, successful operations, and potentially malicious activities.
- Applying User Behavior Analytics (UBA), IP/geolocation correlation, and administrator allowlisting to investigate suspicious account creation.
- Recognizing unauthorized IAM account creation as a potential persistence technique used by attackers.