# CrowdStrike SOAR Fusion Workflow: Automated Detection Triage with OSINT

This directory contains the universal YAML definition for a CrowdStrike Falcon Fusion SOAR Workflow designed to automate the initial triage of endpoint detections.

## Features
- **Trigger**: Automatically executes upon the creation of a `new` detection.
- **Artifact Enrichment**: Gathers comprehensive device, process, and threat intelligence details, both internally and externally.
- **External OSINT Integration**: Queries VirusTotal API for external threat intelligence (hash reputation).
- **Automated Decision Logic**:
  - **False Positive Route**: If the threat intelligence shows 0 malicious hits internally, the VirusTotal malicious score is less than 3, and the severity is Low/Informational, the detection is automatically closed with an audit comment.
  - **True Positive Route**: If malicious counts are detected internally or externally (>= 3 VT hits), or if severity is elevated (Medium/High/Critical), the detection is escalated to `In Progress` status for an analyst and an alert email is sent.
- **Alerting**: Uses `Notifications.SendEmail` to alert `security.incidents@e-arc.com`.

## Deployment Instructions

1. **Access Falcon Fusion:**
   - Log into your CrowdStrike Falcon Console.
   - Navigate to **Configuration > Fusion Workflows** (or SOAR section as per the June 2026 UI structure).

2. **Import Workflow:**
   - Select **Import Workflow** and upload the `Automated_Triage_Fusion_Workflow.yaml` file from this directory.

3. **Configure Variables & Integrations:**
   - Edit the workflow in the visual builder to ensure all integration endpoints are correctly configured.
   - Provide your **VirusTotal API Key** in the `workflow_variables.vt_api_key` default value or SOAR secret store.
   - The SOC alerting email is preconfigured to `security.incidents@e-arc.com` under `workflow_variables.soc_email_address`.
   - Review the assignment queue name (`soc_analysts_queue`) to ensure it matches a valid user group or queue in your Falcon environment.

4. **Activate & Test:**
   - Enable the workflow in **Test Mode** (if available) to validate logic without affecting live detections.
   - Once validated, toggle the status to **Active** to deploy into production.