# Sending events and incidents to Microsoft Sentinel

DSS ONE writes to Sentinel's Log Analytics workspace through the Azure
Monitor **Logs Ingestion API**: a data collection endpoint (DCE) receives the
rows, and a data collection rule (DCR) puts them in two custom tables.

| Table | One row per |
| --- | --- |
| `DSSOneEvents_CL` | policy event above the destination's minimum risk |
| `DSSOneIncidents_CL` | change to an incident (opened, grew, assigned, escalated, resolved). Take the latest row per `IncidentId` for its current state. |

What is sent is what the console's lists show: detector names and counts,
the file or destination, the user, the verdict, the risk score. **Match
evidence and file contents are never sent.** While "Show pseudonyms until a
case is opened" is on, the user is the pseudonym and the account name in a
home-directory path is masked, as in every other feed.

**Not yet verified against a real workspace.** The sink is tested against
fakes of the Entra ID token endpoint and the ingestion endpoint that follow
Microsoft's documented request and response shapes. Check the first rows
arrive (step 6) before relying on the feed.

## 1. Create the tables

In the Sentinel workspace, create both tables from
[`deploy/sentinel/tables.json`](../../deploy/sentinel/tables.json). With the
Azure CLI, one call per table:

```sh
WS=/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>
for t in DSSOneEvents_CL DSSOneIncidents_CL; do
  jq ".$t" deploy/sentinel/tables.json > /tmp/$t.json
  az rest --method PUT --url "https://management.azure.com$WS/tables/$t?api-version=2022-10-01" --body @/tmp/$t.json
done
```

## 2. Create a data collection endpoint

**Monitor → Data collection endpoints → Create**, in the workspace's region.
Copy its **Logs ingestion** URL (`https://<name>.<region>-1.ingest.monitor.azure.com`).

## 3. Create the data collection rule

Fill the placeholders in [`deploy/sentinel/dcr.json`](../../deploy/sentinel/dcr.json)
(region, the DCE's resource id, the workspace's resource id) and create it:

```sh
az rest --method PUT \
  --url "https://management.azure.com/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Insights/dataCollectionRules/dssone?api-version=2023-03-11" \
  --body @deploy/sentinel/dcr.json
```

Open the rule's **JSON view** and copy its **immutableId** (`dcr-` and 32 hex
digits).

## 4. Register an application and grant it the rule

1. **Entra ID → App registrations → New registration** (single tenant, no
   redirect URI). Copy the **Directory (tenant) ID** and **Application
   (client) ID**.
2. **Certificates & secrets → New client secret.** Copy the value now; it is
   shown once. Note its expiry: when it lapses the destination shows
   `AADSTS7000222` and stops until you paste a new one.
3. On the **data collection rule** (not the workspace): **Access control →
   Add role assignment → Monitoring Metrics Publisher** → the application.

That role lets the application write to these two streams and nothing else.
It cannot read the workspace. Role assignments take a few minutes to apply;
a `403` in the meantime is expected.

## 5. Add the destination in DSS ONE

**Settings → Integrations → SIEM**, kind **Microsoft Sentinel**:

| Field | Value |
| --- | --- |
| URL | the DCE's logs ingestion URL from step 2 |
| Directory (tenant) ID, Application (client) ID | from step 4 |
| DCR immutable ID | from step 3 |
| Client secret | from step 4. Sealed under the deployment's key, never shown again |
| Streams | leave the defaults unless you renamed them in the DCR |
| Minimum risk | events below it are not sent; incidents are always sent |

Press **Send test**. A test row (`Channel == "test"`) arrives in
`DSSOneEvents_CL`; ingestion takes a few minutes to become queryable.

## 6. Check it

```kql
DSSOneEvents_CL | where TimeGenerated > ago(1h) | take 10
DSSOneIncidents_CL | summarize arg_max(TimeGenerated, *) by IncidentId | where Status != "resolved"
```

## How delivery behaves

- Every ten seconds, about thirty seconds behind live (the same lag as every
  SIEM destination, so no event committed late is skipped).
- Requests are split under the API's 1 MB limit. A throttled (`429`) or
  failing (`5xx`) request is retried with backoff inside the pass,
  honouring `Retry-After`; an expired token is fetched again once.
- If a batch still fails, the reason is shown on the destination
  (**Last error**) and nothing is skipped: the cursors hold and the backlog
  goes when the workspace accepts again. Delivery is at-least-once; use
  `EventId` and `IncidentId` + `TimeGenerated` to deduplicate.
- Tokens are requested from `login.microsoftonline.com` with the
  client-credentials grant and the `https://monitor.azure.com//.default`
  scope, and reused until five minutes before they expire.
- Only the Azure public cloud is supported.
