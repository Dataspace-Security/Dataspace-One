# What is not built

Each product page already says what is missing in that area. This is the short list of the largest absences, so a plan does not assume them.

## Out of scope

These are product-boundary decisions, not gaps waiting to be filled.

| Area | What you do not get |
| --- | --- |
| Network DLP | No inline or proxy inspection of general network traffic. |
| Server-side DSPM | No scanning of databases or object storage. |
| Email gateway | No mail-transport inspection. The agent is an endpoint client. |
| Cloud and SaaS scanning | No Drive, SharePoint, Salesforce, Slack, or Confluence connectors. |
| Mobile | No native mobile agent. |
| MDM | Not an MDM. Enrol through the Jamf, Intune, or similar tool you already run. |
| Vulnerability scanner | Patch deployment is in the product. A CVE feed matched against inventory is not, and building a scanner is not the plan. |

## Named and not built

| Area | What is missing |
| --- | --- |
| AI egress proxy | A script calling an AI vendor's API, bypassing the browser, is not seen. |
| File encryption | The encrypt verdict is recognised and does nothing. |
| Behaviour analytics | No baseline of a person or a role. |
| Vulnerability management | Inventory exists. A CVE feed matched against it does not. |
| Independent audit | The disclosure process exists. A third-party pentest has not happened. |
| Key managers | Local key and Vault exist. AWS KMS, Azure Key Vault, and PKCS#11 do not. |
| Helm | Docker Compose is the supported install path. |
| Windows kernel enforcement on real hardware | The component has been built and reviewed. It has not been run on real Windows hardware. Until that run, operate in monitor mode. |

Stage 5 items in the catalogue (Linux fanotify enforcement, SCIM groups and break-glass, restore drills, patch key rotation) are written and reviewed. They are not counted as shipped until they have been run. The product pages say which.
