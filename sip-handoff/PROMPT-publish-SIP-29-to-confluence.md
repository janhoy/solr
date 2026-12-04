# Task: publish SIP-29 to the Apache Solr Confluence wiki

You are working for Jan Høydahl (janhoy), an Apache Solr committer. Create one
new Confluence page and make two small edits to the SIP index page. Nothing else.

## Input

- `SIP-29-confluence-storage.xhtml` (next to this prompt, or https://raw.githubusercontent.com/janhoy/solr/claude/magical-carson-bl3wuv/sip-handoff/SIP-29-confluence-storage.xhtml): the page
  body in Confluence storage format. Jan has approved this text. Use it
  byte for byte; do not reword, reformat or "improve" it.

## Access

- Wiki: `https://cwiki.apache.org/confluence` (Confluence Data Center, REST API
  under `/rest/api`).
- Authenticate with Jan's Confluence personal access token:
  `Authorization: Bearer <token>`. Read it from the environment variable
  `CWIKI_TOKEN`. If it is not set, stop and ask Jan to set it. Never print,
  log or write the token anywhere. A JIRA token does not work here.
- First check the login:
  `curl -s -H "Authorization: Bearer $CWIKI_TOKEN" https://cwiki.apache.org/confluence/rest/api/user/current`
  It must return Jan's user, not `"type":"anonymous"`. If anonymous, stop and
  tell Jan.

## Step 1: create the page

- Space key: `SOLR`
- Parent page: "Solr Improvement Proposals", id `135862979`
- Title, exactly: `SIP-29: Schema-declared nested documents`
- Before creating, check that no page with that title exists:
  `GET /rest/api/content?spaceKey=SOLR&title=<url-encoded title>`.
  If one exists, stop and tell Jan.
- Create it:
  `POST /rest/api/content` with JSON
  `{"type":"page","title":"<title>","space":{"key":"SOLR"},"ancestors":[{"id":"135862979"}],"body":{"storage":{"value":"<file contents>","representation":"storage"}}}`
  Build the JSON with a script (e.g. Python `json.dump`), not by hand.
- Read the page back and check: 15 headings, 1 table, 1 code block, no Expand
  macros.
- The page links to the existing page "SIP-28: Modernize the JSON update API"
  (id 467437339). Check that this link resolves. After this page exists, the
  "SIP-29" links on the SIP-28 page resolve too; do not edit the SIP-28 page.

## Step 2: update the index page (id 135862979)

Fetch it with `?expand=body.storage,version`. Make exactly these two changes
to the storage body, as plain string edits. Do not re-serialize or reformat
the rest of the page.

1. `Next SIP Number: 29` becomes `Next SIP Number: 30`.
   If the page does not say 29, someone else has taken the number: stop and
   tell Jan, and do not edit the index.
2. In the "SIPs under discussion" table, add this row directly after the
   existing row for "SIP-28: Modernize the JSON update API":

```xml
<tr><td><ac:link><ri:page ri:space-key="SOLR" ri:content-title="SIP-29: Schema-declared nested documents" /></ac:link></td><td>Discuss</td><td><div class="content-wrapper"><p><ac:structured-macro ac:name="jira" ac:schema-version="1"><ac:parameter ac:name="server">ASF JIRA</ac:parameter><ac:parameter ac:name="serverId">5aa69414-a9e9-3523-82ec-879b028fb15b</ac:parameter><ac:parameter ac:name="key">SOLR-18725</ac:parameter></ac:structured-macro></p></div></td><td><br /></td></tr>
```

The JIRA cell holds the umbrella issue SOLR-18725, same macro as the SIP-28 row.

Show Jan the diff of the storage body (it must contain only those two
changes) and wait for his OK. Then `PUT /rest/api/content/135862979` with
`version.number` = current + 1, the same title, and the edited body. Use a
version message like `Add SIP-29`.

## Rules

- No other pages, edits, comments, labels or attachments.
- Do not send anything to the dev@ mailing list.
- Do not delete anything. If a step fails, stop and report what happened
  and what state the wiki is in.

## Report back

Give Jan, in a few lines:
- the URL of the new SIP-29 page,
- the new version number of the index page,
- anything that did not go as described.

Jan will pass the page URL back to the original session.
