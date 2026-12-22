SOC Homelab Wazuh

Hands-on cybersecurity lab focused on Blue Team operations, security
monitoring, threat detection and incident investigation.

## About the Project

This repository documents the development of a personal Security
Operations Center (SOC) homelab.

The environment is designed to simulate security monitoring activities
and develop practical skills related to SOC Analyst Level 1 (SOC N1),
including event analysis, detection engineering and incident
investigation.

## Objectives

-   Implement a SIEM environment using Wazuh.
-   Monitor Windows endpoints.
-   Collect and analyze security events.
-   Develop and validate detection rules.
-   Investigate suspicious activities.
-   Simulate security incidents in a controlled environment.
-   Explore security automation and external alert notifications.
-   Document practical SOC investigations.

## Lab Environment

  Component             Technology
  --------------------- ----------------------------
  Virtualization        Oracle VirtualBox
  SIEM                  Wazuh 5.0.0
  Server OS             Ubuntu Server 24.04 LTS
  Endpoint OS           Windows 11
  Endpoint Monitoring   Wazuh Agent
  Endpoint Telemetry    Sysmon
  Log Analysis          Wazuh Dashboard / Discover

## Project Structure

``` text
soc-homelab-wazuh/
│
├── cases/
│   └── 01-deteccao-multiplas-falhas-autenticacao/
│
├── architecture/
│
├── documentation/
│
└── README.md
```

## Practical Cases

  Case   Description                                     Status
  ------ ----------------------------------------------- -----------
  01     Detection of Multiple Authentication Failures   Validated

Additional detection scenarios and investigations will be documented as
the lab evolves.

## Skills Developed

-   SIEM deployment and configuration
-   Windows Security Event Analysis
-   Sysmon Event Monitoring
-   Authentication Failure Investigation
-   Wazuh Rules and Monitors
-   Threat Detection
-   Security Event Correlation
-   Incident Investigation

## Disclaimer

This project is intended for educational purposes. All security
simulations are performed in a controlled laboratory environment.

No real-world systems are targeted.

------------------------------------------------------------------------

**Developed as a hands-on Blue Team and SOC Analyst learning project.**
