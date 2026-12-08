# CROSSWITNESS — citation gap fills and new related work (7 Dec 2026)

Prepared for the revision of the 4 Dec IEEE TDSC base draft. Every source below was found through web search on 7 Dec 2026. Check each against the live page before it goes into the .bib.

## Gap 1: vendor detection rules (Introduction)
Suggested sentence: "Commercial and open detection content treats control-plane logging changes as high-signal events. Examples are the Elastic rule 'AWS CloudTrail Log Suspended' (StopLogging), Splunk's 'AWS Defense Evasion Stop Logging CloudTrail' (mapped to ATT&CK T1562.008), and Elastic's 'Azure Diagnostic Settings Deleted' (MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE). All of these match the reconfiguration call itself, not the evidence that is lost afterwards."
- Elastic, AWS CloudTrail Log Suspended. https://www.elastic.co/guide/en/security/current/aws-cloudtrail-log-suspended.html
- Splunk Security Content, AWS Defense Evasion Stop Logging CloudTrail. https://research.splunk.com/cloud/8a2f3ca2-4eb5-4389-a549-14063882e537
- Elastic, Azure Diagnostic Settings Deleted. https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/azure/defense_evasion_insights_diagnostic_settings_deletion

## Gap 2: industry research on evasive variants
- Palo Alto Networks Unit 42, "Blinding the Watchmen: Abusing Cloud Logging Services for Defense Evasion and Visibility". Covers stopping and deleting trails/sinks, log poisoning, attacker-controlled KMS keys that make logs unreadable, and redirecting logs to attacker infrastructure. https://unit42.paloaltonetworks.com/cloud-logging-defense-evasion/
- Rhino Security Labs PoC: a PutEventSelectors bypass that keeps the trail "on" while filtering out management events. https://github.com/RhinoSecurityLabs/Cloud-Security-Research/tree/master/AWS/cloudtrail_guardduty_bypass
- Stratus Red Team technique aws.defense-evasion.cloudtrail-event-selectors (reproducible attack, useful for the RQ0 harness).
- STILL OPEN: no source found yet for CloudTrail Lake event-data-store or Lake-federation evasion specifically. Either find one or reword the sentence so it does not claim prior industry coverage.

## Gap 3: GuardDuty / Sigma / Sentinel baselines
- GuardDuty: the finding Stealth:IAMUser/CloudTrailLoggingDisabled. Since the May 2020 update it also fires on PutEventSelectors changes that leave no events logged. The finding name should be checked against the current GuardDuty finding list, because AWS has been renaming finding types (e.g. the DefenseEvasion:* prefix). https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html
- Sigma: "AWS CloudTrail Important Change", id 4db60cc0-36fb-42b7-9b58-a5b53019fb74. Matches StopLogging, UpdateTrail and DeleteTrail, level medium. Note that it does NOT cover PutEventSelectors, which gives you a concrete baseline gap to measure. https://detection.fyi/sigmahq/sigma/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging
- Datadog OOTB rule "AWS Disable Cloudtrail with event selectors" (an extra baseline that does cover PutEventSelectors).
- Sentinel: no official Microsoft Sentinel rule page has been confirmed yet. Use the Azure-Sentinel GitHub analytic rule for diagnostic-setting deletion, or the Elastic Azure rule above as the Azure baseline.

## New related work to add
- Cloud Security Alliance, "Blinding the Watchmen: Cloud Logging as an Attack Surface", research note, 10 Jun 2026. Argues that disabling logs is now a standard phase of cloud intrusions. https://labs.cloudsecurityalliance.org/research/csa-research-note-cloud-logging-defense-evasion-20260610-csa/
- Unit 42 (above), plus Unit 42's companion piece on tracking threat groups through cloud logging (alert data from 22 industries, Jun 2024 to Jun 2025).
- Positioning point for Section 2: all of these are practitioner sources that describe techniques and detections. None of them measures how much evidence is lost per technique, per provider. That measurement is the gap CROSSWITNESS RQ0 fills.

## Placeholders confirmed by Keshav
- Funding: none (no external funding).
- Conflicts of interest: none.
- Department: Dept. of Networking and Communications, SRMIST.
- Still needed: SRM e-mail; confirmation of the ethics wording (experiments only in accounts the author owns).
