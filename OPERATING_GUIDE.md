# MilterGuard Operating Guide

Start by reviewing MilterGuard's decisions without rejecting mail. Once you
enable enforcement, it blocks unwanted mail and prohibited attachments, learns
trusted senders, and reduces repeat AI scans to keep operating costs low.

For initial installation and activation, follow the
[MilterGuard Quick Start](QUICKSTART.md).

## Contents

1. [Configure the AI service](#configure-the-ai-service)
2. [Connect Postfix to MilterGuard](#connect-postfix-to-milterguard)
3. [Running MilterGuard in accept mode](#running-milterguard-in-accept-mode)
4. [Enable enforcement](#enable-enforcement)
5. [Use result headers](#use-result-headers)
6. [Attachment protection](#attachment-protection)
7. [Rejection history and saved messages](#rejection-history-and-saved-messages)
8. [Trusted mail and adaptive filtering](#trusted-mail-and-adaptive-filtering)
9. [Running AI locally](#running-ai-locally)
10. [Administration commands](#administration-commands)
11. [Routine operation](#routine-operation)
12. [Advanced configuration](#advanced-configuration)
13. [Replay saved email](#replay-saved-email)
14. [Remove MilterGuard](#remove-milterguard)

## Configure the AI service

MilterGuard's configuration file is `/etc/milterguard/milterguard.yaml`.
Edit it before starting the service, preserving its YAML indentation and using
spaces rather than tabs.

The supplied configuration uses OpenRouter. Add your
[OpenRouter API key](https://openrouter.ai) to `ai.api_key`; change the endpoint
and model settings below only if you want to use another service or model.

MilterGuard supports hosted AI services and locally run models through a
compatible API. Hosted services avoid the need to operate inference hardware;
local models give you control over model versions and keep message analysis on
your own systems. Choose the option that suits your privacy, cost and
operational requirements. For local setup guidance, see
[Running AI locally](#running-ai-locally).

### Endpoint and model settings

Choose the service and model that will classify the mail, then set these options
in the `ai` section:

```yaml
ai:
  endpoint: "https://openrouter.ai/api/v1"
  api_key: "replace-with-your-endpoint-api-key"
  endpoint_type: "openrouter"
  model: "qwen/qwen3.6-35b-a3b:exacto"
  thinking_level: 0
  thinking_profile: "qwen3_6"
```

- `endpoint` to the service's base URL, including its API prefix. OpenRouter
  uses `https://openrouter.ai/api/v1`; other supplied endpoint types normally
  use `http://hostname:port/v1`. Use your server's configured base URL and do
  not include `/chat/completions`.
- `endpoint_type` to the service or local server software being used. The
  currently defined options are `gufo`, `halogen`, `llama_cpp`, `vllm`, `lm_studio`,
  `ollama_openai`, and `openrouter`. Add support for other endpoint types to
  `endpoints.yaml`.
- `model` to the exact model name accepted by that service.
- `thinking_profile` to the profile matching the model family. The currently
  defined options include `minicpm5_2b`, `qwen3_5`, `qwen3_6`, `qwen3_8`, `qwen4`, `gemma4`,
  `deepseek_v4`, `deepseek_v4_1`, and `kimi_k2_6`.
  Add support for other model families to `thinking-profiles.yaml`; use `none`
  when the model has no controllable thinking mode.
- `thinking_level` to `0` for normal use and maximum throughput. This disables
  thinking where supported, or selects the model's lowest available setting.
  Increase it toward `4` only if testing shows a worthwhile improvement;
  MilterGuard maps the value onto the choices supported by the model.

Existing schema v2 endpoint and thinking-profile files still work. The supplied
files use schema v3.
- `api_key` to the service credential, or use `api_key_env` to read it from an
  environment variable. For an unauthenticated local server, omit `api_key` or
  set it to `""`; MilterGuard then sends no Authorization header.

The selected model must support image input if image analysis is enabled. Test
the chosen endpoint and model against representative mail before enabling
rejection.

Set `ai.input_cost_per_million_tokens` and
`ai.output_cost_per_million_tokens` to the selected model's USD prices if you
want activity reports to estimate usage costs. Leave both at zero for local or
free inference. Prices are applied when each scan completes, so later changes
do not reprice historical activity.

When using a hosted service, review its data-handling policy carefully.
MilterGuard sends the selected headers, extracted text, links, and qualifying
inline images used for classification. OpenRouter can restrict requests to
providers with a Zero Data Retention policy through its Privacy settings.

### Image analysis and the detection prompt

Image analysis detects scams that conceal their message inside images. Set
`ai.vision_mode` to `off`, `fallback` to inspect images when insufficient text is
available, or `always` to inspect them with every message. MilterGuard never
downloads remote images.

Before starting MilterGuard, review `/etc/milterguard/detection-prompt.txt` and
confirm that its rules match the email you want to reject. The supplied prompt
has been tested with the configured model; test any prompt or model changes in
accept mode against representative legitimate and unwanted email before
enabling rejection.

## Connect Postfix to MilterGuard

MilterGuard verifies SPF, DKIM and DMARC itself by default. To reuse results
from existing authentication filters or adjust verification settings, see
[SPF, DKIM and DMARC configuration](#spf-dkim-and-dmarc-configuration).

Add MilterGuard to `smtpd_milters` in `/etc/postfix/main.cf`. With internal
authentication and no other SMTP Milters:

```text
milter_default_action = accept
milter_protocol = 6
milter_content_timeout = 600s
smtpd_milters = inet:127.0.0.1:8895
```

If `smtpd_milters` already contains other filters, add MilterGuard at the end of
the list. For example, an OpenDKIM service on port 8891 may remain to sign
outbound mail:

```text
smtpd_milters = inet:127.0.0.1:8891, inet:127.0.0.1:8895
```

Use the actual sockets or ports configured on the server. If
`non_smtpd_milters` is already configured, leave its existing filters in place
but do not add MilterGuard. MilterGuard should process SMTP mail only; applying
it to locally submitted system mail can reject legitimate notifications.

`milter_default_action = accept` keeps mail flowing if a Milter is unavailable.
Use `tempfail` instead if Postfix should defer delivery until every configured
Milter is available. `milter_content_timeout = 600s` gives bounded attachment
inspection and AI analysis time to complete. MilterGuard sends progress
responses during long AI operations so Postfix continues waiting.

### Required Postfix connection data

Postfix 3.2 and later supply the required connection data by default. Check
these settings only if you have customised Postfix's Milter macro lists.

Internal SPF verification requires Postfix to supply its `{daemon_addr}`
connect macro. Postfix 3.2 and later include it in the default
`milter_connect_macros`; installations with a customized list must retain it.

MilterGuard supplies the connecting IP, reported hostname, HELO/EHLO identity,
reverse DNS, and forward-confirmation result to the AI as supporting evidence.
DNS failures do not reject or defer mail, and lookup time is bounded by
`milter.connection_dns_timeout`.

Postfix must supply the authenticated user's SASL identity so MilterGuard can
recognize outbound mail, learn trusted correspondents, and authorize email
commands. Without it, mail can still be scanned, but those authenticated-user
features do not operate.

Ensure `{auth_authen}` is present in Postfix's `milter_mail_macros`. Check the
effective values before changing them:

```sh
postconf myhostname milter_protocol milter_content_timeout milter_connect_macros milter_mail_macros smtpd_milters non_smtpd_milters
```

For full MilterGuard functionality, the output should have these
characteristics:

```text
myhostname = mail.example.com
milter_protocol = 6
milter_content_timeout = 600s
milter_connect_macros = ... j ... {daemon_addr} ...
milter_mail_macros = ... {auth_authen} ...
smtpd_milters = ...existing filters..., inet:127.0.0.1:8895
```

The hostname and any existing filter sockets will be specific to the server.
Internal mode requires valid `j` and `{daemon_addr}` connect macros;
`{auth_authen}` must appear in `milter_mail_macros`. MilterGuard must be last in
`smtpd_milters`. If `non_smtpd_milters` appears in the output, it must not
contain MilterGuard.

For other listener arrangements or concurrency tuning, see
[Listener access and capacity](#listener-access-and-capacity). To block known
abusive sending IPs before content analysis, see
[Optional early rejection with Spamhaus ZEN](#optional-early-rejection-with-spamhaus-zen).

### Apply the Postfix configuration

After completing the Postfix setup, check and reload its configuration:

```sh
sudo postfix check
sudo postfix reload
```

## Running MilterGuard in accept mode

The default `accept` mode analyses email and logs the action MilterGuard
would recommend, but allows the message through. Leave it in this mode while you
send representative test messages and observe real mail traffic. Accept mode
does not automatically learn correspondents or update IP reputation from mail
decisions.

Review the journal regularly:

```sh
sudo journalctl -u milterguard --since yesterday --no-pager -o cat
```

With result headers enabled, accepted messages include `X-MilterGuard-*`
headers where applicable. View the message headers or source in your email
client to see the classification, score, confidence, and action. Messages that
bypass analysis do not have an AI classification.

Pay particular attention to legitimate messages classified as unwanted,
unwanted messages classified as legitimate, endpoint failures, and unusually
slow responses. Adjust the detection prompt, model, or rejection threshold when
the results consistently show that a change is needed.

## Enable enforcement

When accept-mode results are satisfactory, set `mode: enforce` and restart
MilterGuard. It will then reject messages classified as unwanted with a score
at or above `filtering.reject_score` and block prohibited executable attachments.

The supplied configuration sets `filtering.ai_error_action: accept`. If AI
analysis fails, MilterGuard therefore delivers the message without an AI
classification rather than delaying legitimate mail during an endpoint outage.
When `filtering.add_email_headers` is enabled, the accepted message is marked
with `X-MilterGuard-Classification: unavailable` and
`X-MilterGuard-Action: accepted-ai-error`. Set
`filtering.ai_error_action: tempfail` instead if the sending server should
retain the message and retry after the AI service becomes available.

### Acceptance without AI analysis

By default, authenticated outbound submissions bypass AI analysis. Known
correspondents and allowlisted sender domains can also bypass it when their
authentication meets the configured requirements, reducing AI usage and cost.

See [Trusted mail and adaptive filtering](#trusted-mail-and-adaptive-filtering)
for how MilterGuard learns and verifies correspondents and configures trusted
sender domains.

### Rejection without AI analysis

In `enforce` mode, MilterGuard can also reject some messages without sending
them to the AI endpoint:

- An active IP reputation block rejects the SMTP transaction at `MAIL FROM`,
  before MilterGuard receives the body. Because the complete message is not
  available, this rejection cannot be added to rejection history or the saved
  message archive. The SMTP response is configured with
  `ip_reputation.reject_message`. Administrators can list, add, and remove these
  IP blocks through the [administration command interfaces](#administration-commands).
- To prevent outsiders from impersonating your own domains, list domains for
  which this server is the only legitimate mail source under
  `filtering.authenticated_only_sender_domains`. MilterGuard then rejects
  unauthenticated messages using those domains—or their subdomains—in the
  visible `From:` address, records and archives the rejection, and adds a strike
  against the sending IP. Do not list a domain if this is not its only valid
  mail server, for example if your organisation operates multiple mail servers
  or a legitimate third party sends email on its behalf.
- Attachment and MIME policies can reject prohibited executable, encrypted,
  unscannable, or malformed content. See
  [Attachment protection](#attachment-protection) for the supported formats
  and configuration choices.
- A manually added sender-blocklist entry rejects mail when every envelope
  recipient has blocked a mailbox in the visible `From:` header. If only some
  recipients have blocked it, MilterGuard continues normal filtering for the
  others and removes the blocked recipients only if the message is ultimately
  accepted. Authenticated SMTP submissions bypass this inbound policy.

The above checks take place before AI analysis.

Continue reviewing decisions after enabling enforcement. AI classification is
not perfectly deterministic, and changes made by an AI provider can alter a
model's behaviour even when the configured model name remains unchanged.

## Use result headers

The supplied configuration enables `filtering.add_email_headers`, so accepted
mail includes MilterGuard's classification, score, confidence, and action where
applicable. These headers are available in both `accept` and `enforce` modes.

### Deliver classified mail to the Junk folder

MilterGuard's result headers can be used by a server-side delivery filter or
mail client to move flagged messages into a Junk or Spam folder. For example,
this Dovecot Sieve rule moves every message classified as unwanted:

```sieve
require ["fileinto"];

if header :is "X-MilterGuard-Classification" "unwanted" {
    fileinto "Junk";
    stop;
}
```

This is particularly useful with `mode: accept`, where MilterGuard accepts all
mail and leaves the final delivery decision to another filter. To move only
lower-confidence unwanted classifications, use:

```sieve
require ["fileinto"];

if allof (
    header :is "X-MilterGuard-Classification" "unwanted",
    header :is "X-MilterGuard-Confidence" "low"
) {
    fileinto "Junk";
    stop;
}
```

In `enforce` mode, unwanted messages at or above `filtering.reject_score` are
rejected; the rule above handles accepted unwanted messages only when their score is also
below `filtering.low_confidence_score`. That setting labels either classification
as low confidence below its value and high confidence at or above it, independently
of rejection policy. Its default is `0.8`. To review low-confidence legitimate
classifications as well, use a corresponding rule:

```sieve
if allof (
    header :is "X-MilterGuard-Classification" "legitimate",
    header :is "X-MilterGuard-Confidence" "low"
) {
    fileinto "Junk";
    stop;
}
```

Set `filtering.add_email_headers` to `false` to disable result headers. Adjust
`Junk` if your destination mailbox has a different name. Equivalent rules can
be configured in a mail client instead of Sieve. Before relying on these
headers, ensure that forged incoming copies cannot survive. MilterGuard replaces
existing `X-MilterGuard-*` result headers when Postfix offers Milter
change-header support. In `trusted_headers` mode, the recommended Postfix
`header_checks` rules also remove them at the SMTP boundary.

### Attachment-policy result headers

When attachment policy positively identifies a prohibited file in `accept`
mode, AI analysis is skipped. The message receives
`X-MilterGuard-Classification: not-scanned`,
`X-MilterGuard-Confidence: unavailable`,
`X-MilterGuard-Action: accepted-accept-mode`, and
`X-MilterGuard-Policy: prohibited-attachment`, with no score. This is a file
policy finding, not a judgment that the communication is spam or fraud.
Inspection errors do not receive this policy label. In `enforce` mode,
prohibited attachments still cause SMTP rejection before AI analysis, including
when nested inside an attached email.

## Attachment protection

MilterGuard provides basic virus protection by rejecting executable
attachments before AI analysis. It checks configured filename extensions and
recognizes Windows PE, Linux ELF, Mach-O, and executable script signatures, so
simply renaming an executable does not conceal it. This is deliberately narrower
than a full antivirus engine and does not identify every form of malicious
document or exploit.

Set `attachments.blocked_extensions` to the filename extensions you want to
block. The sample configuration provides a recommended list. An omitted or
empty list disables filename-extension blocking and the format signature
checks tied to those entries. General executable signature checks still follow
`attachments.inspect_file_signatures` when `attachments.block_executables` is
enabled. If you previously relied on the built-in extension list, copy the
recommended list into your configuration to retain extension-based blocking.

By default, MilterGuard rejects Word, Excel, and PowerPoint files containing
VBA, including legacy `.doc`, `.xls`, and `.ppt` and ZIP-based Office files.
Set `attachments.detect_office_vba: false` to disable this check independently
of extension blocking and file signature checks. When upgrading from a build
that used `detect_excel_executables`, replace that key with `detect_office_vba`
when installing the new binary. The configuration loader rejects unknown keys.
The scanner checks the document structure even if the attachment is renamed
or the VBA project has no readable source. Direct Office attachments are
checked independently of `inspect_archives`, which still controls traversal
of outer archives. Legacy PowerPoint checks VBA metadata across saved edits,
which can flag VBA retained in a previous edit. Excel
4.0/XLM macros and arbitrary embedded objects require separate inspection.
Incomplete inspection follows `attachments.unscannable_action`. Recognized
encrypted Office packages follow `attachments.encrypted_archive_action`.

Set `attachments.reject_ole_objects: true` to reject OLE objects declared
in Open XML Office packages and RTF attachments. This optional rule defaults
to `false` and operates independently of executable blocking. It checks
package relationships and RTF object groups, including RTF contained in Word
packages. It can reject legitimate embedded objects, such as spreadsheets in
Word documents. Plain RTF imports are allowed by this rule. Legacy binary
Office documents such as `.doc` are outside its scope. Inspection limits and
the configured incomplete-inspection action still apply.

`attachments.reject_type_mismatch` defaults to `true`. It rejects clear
mismatches between recognised filename extensions and detected file types,
including inside inspected archives. A PDF filename containing HTML is one
example. Each supported extension has a list of compatible signatures. A
`.docx` can contain either ZIP data or the OLE container used by encrypted
Office documents. Unknown types continue through the existing checks. Set
`reject_type_mismatch` to `false` to disable this check independently of
executable blocking.

ZIP, TAR, GZIP, and BZIP2 archives are inspected in memory without extracting
files onto disk. The supplied configuration also blocks 7z and RAR attachments
because MilterGuard cannot inspect their contents. Attachment size, archive
depth, file-count, and total uncompressed-size limits protect the service from
oversized files and archive bombs.

ZIP entry counts include directories. All ZIPs in a message, including nested
ZIPs, also share a 1 MiB metadata limit. Exceeding either limit is handled by
`attachments.unscannable_action`.

The supplied blocklist also rejects uncommon Windows launchers and scripts,
application installers, OneNote packages, and disk-image formats that are
unsafe or cannot be fully inspected. Reliable signatures for Windows shell
links, CAB, CHM, ISO, VHD/VHDX, DMG, OneNote, and Android DEX content are
recognized even after renaming. Each of these content checks follows its
corresponding `blocked_extensions` entry, so removing an extension deliberately
also permits that format's signature.

The `attachments` configuration controls what happens when an archive is
encrypted or content cannot be completely inspected. Each condition may be
accepted, rejected, or temporarily deferred with `tempfail`. In the supplied
configuration, encrypted archives and other unscannable content are rejected.
Selecting `attachments.unscannable_action: accept` continues to AI analysis
instead. The separate `attachments.invalid_mime_action` setting controls
permanently invalid or ambiguous MIME structure; it defaults
to rejection because retrying cannot repair the message. Accept mode records
the proposed attachment action but still accepts the message.

Set `attachments.add_ip_reputation_strike: true` to count a rejected,
positively identified prohibited attachment against the sending IP. This can
quickly block malware-infected or persistently malicious senders. It does not
count type mismatches, encrypted archives, invalid MIME, inspection errors,
or content that is merely unscannable; authenticated submissions and configured IP or reverse-DNS
domain exclusions also remain protected.

## Rejection history and saved messages

Rejection history lets you review why mail was rejected and retrieve the
original message when saving is enabled. Use `REJECTIONS` to list records and
`REJECTION <id>` to inspect one through the
[administration commands](#administration-commands).

The `rejection_history` configuration records the sender, recipients, time,
subject, and reason for enforce-mode rejections by AI, attachment or MIME
inspection, sender-domain and blocklist policies, or content-processing limits.
It also records recipients removed by a sender blocklist when delivery
continues to others. IP blocks act before the message is received, so those
rejections cannot be recorded or saved here.

Enable `rejection_history.save_messages` to save originals as `.eml` files.
Copies are organized beneath `message_directory` as `YYYY/MM/DD`, with the
rejection ID as the filename.

The archive may contain private correspondence and dangerous attachments, so
restrict access to it. Retention cleanup runs at startup and every 24 hours.
If the archive exceeds its `rejection_history.message_max_total_bytes` target
size, daily cleanup removes the oldest retained
messages until it is below the target. `rejection_history.expiry` controls both
the database record and saved-message lifetime, keeping the two parts aligned.
Archive errors are logged but never alter the SMTP filtering decision.

The rejection database may temporarily exceed its `max_entries` target between
maintenance runs; expired and excess oldest entries are then removed
automatically. Setting `rejection_history.expiry` to `0s` disables the history
and requires `save_messages` to be disabled as well.

## Trusted mail and adaptive filtering

Authenticated outbound mail is not scanned by default. MilterGuard uses
accepted outbound mail to learn which external addresses each local user
corresponds with. These addresses are immediately added to the allowlist and can
bypass future scanning when the configured authentication requirements are met.
The supplied configuration requires either SPF or DKIM to pass and align with
the visible `From:` domain before a known correspondent bypasses scanning.
When outbound-recipient learning is enabled, sending to an address also removes
an exact-address block for that local user. Domain and server-wide blocks
remain in force. Set `filtering.scan_authenticated` to `true` to scan
authenticated submissions as well.
Authenticated submission client addresses are never blocked or otherwise
modified by IP reputation, even when authenticated mail scanning is enabled.
MilterGuard can also learn inbound senders that repeatedly receive a
high-confidence legitimate classification and pass the configured authentication
checks. By default, the same aligned SPF or DKIM requirement applies to learning.

This reduces cost and avoids repeatedly classifying routine mail. Entire email
domains can also be allowlisted in the configured trusted-sender domains file.
The supplied file contains a curated low-risk sender list whose messages bypass
scanning only when trusted, aligned SPF or DKIM authentication passes. Merely
forging an address in one of these domains therefore does not bypass filtering.

The `authentication.trust_requirement` setting controls which aligned result
these trust-based policies accept: `dkim`, `spf`, `either` (SPF or DKIM), or
`both` (SPF and DKIM). The default `either` policy offers the broadest practical
compatibility. Select `dkim` for a stricter policy that cannot be satisfied by
an excessively permissive SPF record. The individual
`require_authentication` settings can disable this check for automatic inbound
learning, correspondent bypass, or trusted sender-domain bypass independently.

For visible `From:` domains supported by a trusted DKIM, SPF, or DMARC pass, the
optional `domain_registration` feature obtains the registrable domain's creation
and expiry dates through RDAP and supplies its age to the AI as supporting
evidence.
An uncached lookup sends the sender's registrable domain name to an external
RDAP service, but not the email address or message content. Set
`domain_registration.enabled: false` to disable these lookups.
Lookup failures never reject or defer mail.

When MilterGuard rejects unwanted mail, it records the sending IP address.
Repeated attempts can then be rejected without another AI request, and persistent
offenders receive longer blocks. Legitimate traffic gradually reduces an IP's
negative reputation. In the supplied configuration, each legitimate message
removes one recorded unwanted-mail strike, although an active block continues
until it expires. Configured shared mail providers are protected from automatic
blocking.

The `ip_reputation.ip_allowlist` prevents trusted IP addresses and networks from
ever being blocked. The `ip_reputation.domain_allowlist` provides the same protection for
sending hosts whose reverse-DNS hostname matches a listed domain or subdomain,
but only after the hostname has been forward-resolved back to the connecting IP.
This protects shared mail providers without allowing a forged PTR record to
bypass reputation handling.

## Running AI locally

The recommended Qwen3.6-35B-A3B model provides strong results with relatively
modest hardware requirements. A system with an 8 GB GPU, such as an RTX 4060,
and 32 GB of system RAM should work well with a suitable quantization and
configuration.

The model is available from:

https://huggingface.co/unsloth/Qwen3.6-35B-A3B-GGUF

Choose the largest quantization that fits comfortably within the available GPU
and system memory. Quantizations below 4-bit may reduce classification quality
and are not recommended. This practical guide explains how to run the model
efficiently with limited GPU memory:

https://piefed.crash.cx/c/localllama/p/123973/how-to-run-qwen-35b-a3b-on-4gb-to-8gb-of-vram-with-24-gb-system-ram

Serve the model through llama.cpp:

https://github.com/ggml-org/llama.cpp

Set MilterGuard's AI timeout high enough for the slowest messages and image
analysis, and keep the MTA's Milter timeout longer than the AI timeout. Start
with `ai.max_concurrent: 2`, then increase it only if the server can handle
additional requests without excessive memory use or response times.

Before using a local model on live mail, follow [Replay saved email](#replay-saved-email)
to check its classification accuracy and response time against representative
legitimate, spam, and scam messages.

## Administration commands

### Command line

MilterGuard provides an interactive administrator interface for managing
allowlists, IP blocks, and rejection history:

```sh
sudo milterguard --command-mode
```

If MilterGuard uses a non-default configuration file, specify it explicitly:

```sh
sudo milterguard --config /path/to/milterguard.yaml --command-mode
```

Command mode permits administrative operations on the live database, so the
MilterGuard service does not need to be stopped.
Use the Up and Down arrow keys to revisit commands from the current session;
the ten most recent commands are remembered between interactive sessions.

Available commands are:

```text
ACTIVITY [day|week|month|year|all]
WHITELIST ADD sender@example.com recipient@example.com
WHITELIST DELETE sender@example.com [recipient@example.com|*]
WHITELIST LIST [recipient@example.com|*] [day|week|month|year|all]
BLOCKLIST ADD sender-pattern recipient@example.com|*
BLOCKLIST DELETE sender-pattern recipient@example.com|*|ALL
BLOCKLIST LIST [recipient@example.com|*]
REJECTIONS [recipient@example.com|*] [day|week|month|year|all]
REJECTION id
IP LIST [day|week|month|year|all]
IP LIST LOOKUP [day|week|month|year|all]
IP ADD 192.0.2.1
IP DELETE 192.0.2.1
HELP
EXIT
```

- `ACTIVITY` reports filtering activity, failed AI evaluations, estimated AI
  cost, and service uptime. See [Activity report fields](#activity-report-fields)
  for how outcomes are counted. This command is restricted to administrators.
- `WHITELIST ADD`, `WHITELIST DELETE`, and `WHITELIST LIST` manage trusted
  correspondent addresses. Adding an address removes an exact-address block
  for the same recipient. It does not override a domain or server-wide block.
- `BLOCKLIST ADD`, `BLOCKLIST DELETE`, and `BLOCKLIST LIST` manage manual
  visible-sender blocks. A sender pattern is either one exact mailbox or
  `*@example.com`; arbitrary wildcards are not supported. Command-line
  additions and deletions require an explicit recipient or scope. For these
  commands, `*` identifies the server-wide entry. Administrators can use `ALL` with
  `BLOCKLIST DELETE` to remove the matching pattern from every recipient scope.
  Adding an exact-address block removes the corresponding trusted relationship
  for that recipient; a server-wide exact-address block removes it for every
  recipient.
- `REJECTIONS` lists rejected messages, including their rejection IDs and
  reasons.
- `REJECTION <id>` displays the rejection information and decoded, cleaned
  plain-text body. When the original saved message is available, it also reports
  the archive path and size.
- `IP LIST` shows active short and repeat-offender blocks. `IP LIST LOOKUP`
  also performs reverse-DNS lookups and includes each hostname or `(not found)`.
- `IP ADD` creates a manual block using the configured repeat-offender duration,
  or the short duration when repeat-offender blocking is disabled. When
  `ip_reputation.repeat_refresh_on_attempt` is enabled, delivery attempts extend a manual
  block that uses repeat-offender behaviour in the same way as an automatically
  created repeat-offender block. `IP DELETE` removes the IP reputation record.
- `HELP` displays the command summary. `EXIT`, `QUIT`, or Ctrl-D closes the
  session.

Listing and activity commands that support a date period default to the
previous week. `BLOCKLIST LIST` has no date filter and lists unexpired entries
regardless of when they were added. Recipient-scoped administrator listings
default to all local recipients.
`day`, `week`, `month`, and `year` select activity since the corresponding
point in the past; `all` removes that additional date filter while retaining
configured expiry rules. Correspondent and active-IP listings use last activity;
rejection history uses rejection time. Interactive lists are printed from
oldest to newest so the latest entries appear immediately above the prompt.
Each listing returns at most 1,000 matching records and reports when that limit
has been reached; use a shorter date period where supported or a recipient
filter to narrow a large result.

Sender-blocklist entries are recipient scoped and expire after
`sender_blocklist.expiry`; adding the same entry again refreshes its expiry.
Only administrators can use recipient `*` to create a server-wide rule. When
`sender_blocklist.include_subdomains` is enabled, `*@example.com` also matches
mailboxes beneath subdomains such as `sender@mail.example.com`. Changing that
setting immediately changes the interpretation of all existing domain rules.
Rules match only normalized mailboxes parsed from the visible `From:` header;
they do not match the SMTP envelope sender, display name, `Reply-To:`, body
text, or an AI inference. Periodic maintenance enforces
`sender_blocklist.max_entries`, and `sender_blocklist.reject_message` controls
the SMTP response used when every recipient blocks the sender.

The processed body shown by `REJECTION <id>` is regenerated with the current
MIME and HTML parser, so it may differ from the text originally supplied to the
AI. Connection and authentication analysis is not reconstructed.

For bulk additions or deletions to the contact or IP databases, commands can
also be read from a file or pipeline:

```sh
sudo milterguard --command-mode < commands.txt
```

### Email commands

The optional email command interface lets authenticated users manage their
filtering settings and receive results by email. Administrators can also manage
other users and run `ACTIVITY` and IP commands.

Enable and configure `email_commands` in
`/etc/milterguard/milterguard.yaml`. Set `recipient` to the local command
address, replacing `example.com` with a domain received by your server:

```yaml
email_commands:
  enabled: true
  recipient: "milterguard@example.com"
```

Add the following entry to `/etc/aliases`, then run `newaliases`:

```text
milterguard: /dev/null
```

To enable an administrator, add their SASL login name to `administrators` in
the `email_commands` configuration. Administrators can manage or inspect any
local recipient and use `*` to select all recipients. Leave
`allow_authenticated_users` set to `false` if only administrators should be
able to issue commands.

To also permit normal local users to access commands relevant to their email
address only, set `allow_authenticated_users` to `true`. MilterGuard must
verify that the envelope-sender address belongs
to the authenticated SASL user. With `verify_sender_via_aliases` set to `true`,
it performs this verification using `/etc/aliases`. If alias verification is
disabled, you must configure Postfix to enforce sender ownership instead. For
example, create `/etc/postfix/sender_login_maps` containing:

```text
phil.anderson@example.com philip
alias@example.com         philip
```

Then run `sudo postmap /etc/postfix/sender_login_maps` and merge these settings
into `/etc/postfix/main.cf`:

```text
smtpd_sender_login_maps = hash:/etc/postfix/sender_login_maps
smtpd_sender_restrictions = reject_authenticated_sender_login_mismatch
```

Place the restriction before any rule broadly permitting authenticated clients.
Without alias verification or Postfix sender ownership enforcement, an
authenticated user could impersonate another local address and manage its
MilterGuard data. Check and reload Postfix after making changes:

```sh
sudo postfix check
sudo postfix reload
```

Send the command email to the configured address as its sole recipient, with
one command on each line. Commands run in order, and one reply contains all
results. Processing stops at the first unrecognized line, allowing quoted text
or a signature to follow. Listing results are newest-first. Listings that
support a date period default to the previous week; `BLOCKLIST LIST` lists
unexpired entries without a date filter.

Ordinary users omit the recipient from `WHITELIST`, `BLOCKLIST`, and
`REJECTIONS` commands; MilterGuard uses their verified sender address.
For example, `BLOCKLIST ADD fred@example.com` or `BLOCKLIST ADD *@example.com`
blocks that sender only for the requesting user. Administrators may specify
another recipient or use `*` as described in the command reference.

For messages addressed to several recipients, blocked deliveries are removed
silently while other deliveries continue through normal filtering. If the MTA
cannot remove individual recipients, MilterGuard leaves them in place and logs
a warning about the unenforced blocks.

Keep command emails short and avoid large quoted replies. If the command body
cannot be fully read within the size and processing limits, no commands run
and MilterGuard sends a command-failed reply.

`REJECTION <id>` is restricted to messages addressed to the requesting user;
administrators may retrieve any record. Its reply contains the rejection reason
and processed body and, when available, attaches the original message as
`rejection-<id>.eml`.

Email command replies are limited to `milter.max_message_size`, including text,
MIME headers, and attachment encoding. Attachments that fit are
included in request order; duplicate requests include the original only once.
The reply lists rejection IDs omitted for size and suggests requesting them
individually. If an individual message still cannot fit, retrieve it using
command mode. Long reply text may also be truncated with a notice.

Viewing saved messages is subject to processing limits; incomplete results
include a notice. Preparing an email reply has a one-minute deadline. If it
expires, remaining results are omitted with a notice; commands already executed
are not undone.

Replies are submitted through `email_commands.smtp_host`, which defaults to
`127.0.0.1:25`. `email_commands.smtp_tls` controls transport encryption:
`off` never attempts STARTTLS, `opportunistic` uses STARTTLS when a non-loopback
server advertises it, and `required` refuses to send unless STARTTLS with a
valid server certificate can be established. An advertised STARTTLS service
that fails negotiation or certificate verification is never downgraded to
plaintext. Replies can contain allowlist and rejection-history data, so use
`required` with remote SMTP servers where possible. SMTP authentication is not
currently supported.

### Activity report fields

`ACTIVITY [day|week|month|year|all]` reports recorded events within the selected
period and retained history. The counters survive service restarts; uptime does
not. Counts describe MilterGuard decisions, not confirmed delivery to a mailbox.

| Output field | Meaning |
| --- | --- |
| Activity | Selected reporting period; defaults to the past week. `all` includes all retained activity. |
| Service uptime | Time since the last recorded service start, in whole minutes; `unavailable` if no usable start information exists. |
| Retention | Configured `activity.expiry`, not the selected period or the age of the oldest event. |
| Total rejected | Sum of the rejection categories listed below it. Temporary failures and failures to send the Milter response are excluded. |
| Rejected — AI classification | Messages rejected through the AI evaluation path, normally because an unwanted classification met `filtering.reject_score`. |
| Rejected — IP reputation | Messages rejected because the connecting IP had an active reputation block, without an AI evaluation. |
| Rejected — Attachment policy | Messages rejected by attachment inspection, including prohibited attachments and inspection problems configured to cause rejection. |
| Rejected — Protected sender-domain policy | Unauthenticated SMTP submissions claiming a visible From domain listed in `filtering.authenticated_only_sender_domains`. |
| Rejected — Sender blocklist | Whole messages rejected because every recipient was covered by a matching sender-blocklist entry. |
| Rejected — Content processing resource limit | CPU or memory limit rejections under `ai.html_resource_limit_action: reject`. |
| Rejected — Content processing DoS protection | CPU or memory limit rejections under `ai.html_resource_limit_action: dos-reject`. |
| Rejected — Incomplete inspection | Incomplete content rejected under `ai.incomplete_body_action: reject`. |
| Total accepted | Sum of the acceptance categories listed below it. This is not a count of every message passing through the server. |
| Accepted — AI classification | Messages accepted through the AI evaluation path: legitimate results, unwanted results below the rejection threshold, or results accepted because the service is in accept mode. Also includes evaluation failures accepted under `filtering.ai_error_action: accept`. |
| Accepted — Correspondent whitelist | Messages that bypassed AI analysis through the correspondent allowlist. |
| Accepted — Trusted sender domain | Messages that bypassed AI analysis through the trusted sender-domain allowlist. |
| Accepted — Content processing resource limit (accept mode) | Resource-limit rejections overridden by accept mode. |
| Accepted — Content processing DoS protection (accept mode) | DoS-protection rejections overridden by accept mode. |
| Accepted — Incomplete inspection (accept mode) | Incomplete-inspection rejections overridden by accept mode. |
| Recipient deliveries removed by sender blocklist | Number of individual recipients removed from transactions that could continue to other recipients. This is a recipient count, not a rejected-message count; the remaining message can also contribute to another outcome category. |
| Total AI scans | Message evaluations, including failed evaluations, temporary failures and response failures. Counts each evaluation once, regardless of API retries. Excludes bypasses and content-processing policy decisions; includes incomplete content sent for analysis. |
| AI evaluations failed | Evaluations with an analysis error. This is a subset of Total AI scans. |
| Total token cost | Estimated cost using endpoint-reported usage and the prices configured at evaluation time. Missing usage can undercount costs; later price changes do not alter earlier costs. |
| Average cost per message scanned | Total token cost divided by Total AI scans, including failed evaluations in the denominator. Displays `N/A (no scans)` when that count is zero. |

Accepted and rejected totals need not add up to Total AI scans: they include
non-AI decisions, while scans also include temporary failures and response
failures. Some paths, such as unscanned authenticated submissions, administrative
commands, and attachment or protected-domain decisions overridden in accept
mode, do not contribute to these totals.

The activity report's service uptime is elapsed time since the last recorded
server start. An unclean shutdown can leave that status stale until the next
server start; it is not a service-liveness check. Use only one serving
MilterGuard instance with a given database.

## Routine operation

Keep the service, detection prompt, and model under review as the mail you receive
changes. Check the journal for rejected mail, endpoint errors, attachment-policy
decisions, and changes in classification quality. After changing the prompt,
model, confidence threshold, or filtering policy, repeat the
[mailbox replay tests](#replay-saved-email) before restarting production.

Invalid API credentials and insufficient API credit are logged as distinct
error-level events with `endpoint_error_kind` and `endpoint_status_code` fields,
making them suitable for journal monitoring and alerts.

Review `/etc/milterguard/trusted-sender-domains.txt` periodically and remove
domains that no longer represent low-risk, organization-controlled senders. Add
new domains conservatively because matching, authenticated mail bypasses AI
analysis. List one lowercase, exact domain per line; wildcards are not accepted.
An entry such as `amazon.com` also matches its subdomains, but regional domains
such as `amazon.co.uk` and `amazon.de` must be listed separately. With
`filtering.sender_domain_allowlist_require_authentication` enabled, a matching domain
bypasses AI only when MilterGuard receives the aligned authentication selected
by `authentication.trust_requirement`. Restart MilterGuard after changing the
file.

If the trusted-domain file is missing, empty, or unreadable, MilterGuard logs a
warning and continues with trusted-domain bypass disabled.

Keep `logging.include_ai_input` disabled during normal operation. To log AI
input, set it to `true` and set `logging.level: debug`; the flag alone produces
no AI-input logs at the default `info` level. This writes the complete textual
AI input - including message content, links, and personal data - to the system
journal. Use it only temporarily for diagnostics; inline image bytes are not
logged.

Successful decision logs include the email subject when
`logging.include_subject` is `true`, as it is in the supplied configuration.
Subjects may contain personal or sensitive information; set this option to
`false` if they should not be written to the system journal. Set
`logging.include_connections` to `true` only when connection-open and
connection-close debug messages are useful for troubleshooting. These messages
also require `logging.level: debug`.

### Data storage and maintenance

Learned correspondents, sender blocklist entries, rejection history, IP
reputation, cached domain registration data, and activity history are stored in
`/var/lib/milterguard/milterguard.db`. Stop
MilterGuard before copying this SQLite database so the backup is complete and
consistent. Back it up when moving the learned state to another machine.

`persistence.cleanup_interval` controls periodic removal of expired and excess
database records and must be at least one minute. Cleanup also runs at startup.

Activity history is retained for `activity.expiry`, which defaults to one year.
Expired activity is removed at startup and every 24 hours, even when
saved-message archiving is disabled.

### Configuration changes and upgrades

The portable tarball installer preserves files in `/etc/milterguard` during an
upgrade and installs current reference files under
`/usr/local/share/milterguard/configs`. Compare those copies when reviewing new
release options; preserve site-specific values and secrets when updating your
configuration.

Validate configuration changes and test the configured AI endpoint before
applying them:

```sh
sudo milterguard --config /etc/milterguard/milterguard.yaml \
  --check-config --check-endpoint
```

The endpoint check sends one synthetic test email through the configured model
and detection prompt. Success is reported as `configuration is valid` followed
by `Endpoint OK`.

## Advanced configuration

### Listener access and capacity

Loopback TCP listeners are usually simplest when several Milter services are in
use. Unix sockets also work, but their directory ownership, permissions, and any
Postfix chroot must be configured correctly. If a Unix socket is shared through
a group, limit membership to Postfix, MilterGuard, and other explicitly trusted
mail-filter processes. Every process able to connect is trusted to act as the
MTA.

MilterGuard trusts connection details and authentication data supplied through
its listener, so only Postfix should be able to connect. The supplied
`milter.allowed_peer_ips` setting permits loopback connections only. If Postfix
runs on another machine, add only that server's address or a tightly scoped CIDR
and restrict the Milter port with a firewall. Unix listeners rely on directory
and socket permissions instead.

`milter.max_connections` bounds the number of messages MilterGuard can hold at
once, including messages waiting for an AI analysis slot. The supplied value of
`64` provides headroom above `ai.max_concurrent: 8` while limiting aggregate
memory use. Memory-constrained systems may use a lower value, but should retain
enough headroom above AI concurrency for normal mail bursts. Increasing AI
concurrency helps only when the configured service can process the additional
requests efficiently; locally hosted AI commonly needs a lower value.

Before starting MilterGuard for the first time, confirm that its configured
listener is available:

```sh
sudo milterguard --config /etc/milterguard/milterguard.yaml \
  --check-config --check-port
```

Run this check only while MilterGuard is stopped; a running instance already
occupies its listener and will correctly cause the check to fail.

### Optional early rejection with Spamhaus ZEN

Spamhaus ZEN can reject mail from known abusive sending IP addresses before
MilterGuard receives the message body or starts AI analysis. This reduces mail
processing and API usage while complementing, rather than replacing,
MilterGuard's content analysis.

Configure the check in Postfix so trusted networks and authenticated submission
clients bypass it. Ensure that your use complies with the
[Spamhaus usage terms](https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service/)
and follow the current
[Spamhaus DNSBL guidance](https://www.spamhaus.org/faqs/dnsbl-usage/).
Do not query the public Spamhaus service through a public DNS resolver such as
`1.1.1.1` or `8.8.8.8`; use a suitable local resolver or Spamhaus DQS.

### Content limits

`ai.max_body_chars` bounds the processed email body supplied to the model. If a
tagged HTML body is too large, MilterGuard first removes content it has
confidently identified as concealed and leaves location markers. If the result
is still too large, it retains one continuous prefix and reports the omitted
remainder. Independently extracted links remain available within their limits.

`ai.compact_prompt_urls` defaults to `true`. It shortens unusually long URL
components in the model-facing body while retaining domains and query parameter
names. Set it to `false` to give the model complete URLs; this preserves more
forensic evidence at the cost of additional input tokens and potentially
earlier body truncation.

`ai.max_html_parse_cpu_ms` limits the CPU time used to prepare message content
for the analysis prompt, including MIME, plain-text, HTML and CSS processing.
The default is 250 milliseconds and the value must be positive. Time spent
waiting for CPU does not consume the allowance.
MilterGuard refuses to start if its operating environment does not provide the
CPU clock required to enforce this limit.

`ai.max_html_parse_memory_bytes` limits accounted memory allocations during
message preparation. The default is 67108864 bytes (64 MiB), and the accepted
range is 8-512 MiB.
Raising it permits more memory use by both legitimate and hostile mail. It is
not a ceiling on total process memory, which includes other allocations and
memory awaiting release.

Fallback uses a simpler extraction method with its own CPU and memory
allowances of the same sizes. A message can therefore consume nearly twice
the configured CPU allowance and allocate up to both memory allowances.
Allow capacity for `ai.max_concurrent` analyses plus email commands and saved
message viewing, which can run alongside them. Use an operating system or
container memory limit if a hard process-wide ceiling is required.

### Handling resource limits and incomplete messages

Set `ai.html_resource_limit_action` to choose what happens when either the CPU
or memory allowance is exhausted:

- `reject` (the default) rejects without an IP-reputation penalty.
- `dos-reject` rejects as a suspected attack and applies the configured sending-IP
  reputation block and repeat-offender escalation. Authenticated submissions
  and configured IP or reverse-DNS exclusions remain protected from penalties.
- `fallback` attempts simpler extraction and continues toward AI analysis.

Both rejection actions use SMTP 550 5.7.1 with the message: "Message rejected
because content processing exceeded server resource limits". Parser failures
and structural limits may use fallback under any action when neither resource
allowance has been exhausted.

If processing continues with incomplete content, `ai.incomplete_body_action`
determines whether to scan it or reject it.

Set `ai.incomplete_body_action` to `scan` (the default) to classify the retained
body with an explicit limitation notice. Set it to `reject` to record a
rejection without asking the model when truncation, malformed content, decoding
failures or processing limits leave evidence incomplete. This includes failures
in alternative message bodies, even if another body is readable. Uncertainty
about whether HTML content is visible does not itself trigger this policy.
In accept mode, both resource-limit and incomplete-inspection rejections are
recorded but the message is still accepted.

Incomplete-inspection rejection is a policy decision, not an AI verdict. It
adds no IP-reputation strikes and makes no correspondent-learning updates. The
SMTP rejection explains that the content could not be fully inspected. In
accept mode, generated result headers report `not-scanned`, confidence
`unavailable`, action `accepted-accept-mode`, and policy
`incomplete-inspection`, with no score. Logs and activity reports distinguish
these decisions from AI classifications.

### SPF, DKIM and DMARC configuration

#### Internal authentication (default)

The supplied configuration uses `authentication.mode: internal`, which is
recommended for new installations. MilterGuard calculates inbound SPF, DKIM,
and DMARC directly from the SMTP transaction and the byte-exact message. These
results are used only for MilterGuard's filtering, AI evidence, bypass, and
learning decisions.

#### Reuse existing authentication filters

If the server already has a complete, reliable local authentication stack, set
`authentication.mode: trusted_headers` to reuse its SPF, DKIM, and DMARC results.
This avoids repeating its DNS lookups and cryptographic verification.
MilterGuard must run after those filters and must trust only their locally
generated results. OpenDKIM alone normally supplies DKIM results, not the
complete SPF, DKIM, and DMARC evidence MilterGuard can use.

`correspondents.trusted_authserv_ids` must list the `authserv-id` values that
your local filters put in `Authentication-Results`. The default,
`$mta_hostname`, trusts results identified by the Postfix hostname.

In `trusted_headers` mode, the local authentication filters must precede
MilterGuard. A typical complete chain is:

```text
OpenDKIM → OpenDMARC → MilterGuard
```

For example, with OpenDKIM on port 8891 and OpenDMARC on port 8892:

```text
smtpd_milters = inet:127.0.0.1:8891, inet:127.0.0.1:8892, inet:127.0.0.1:8895
```

#### Protect authentication and result headers

In `trusted_headers` mode, Postfix must remove externally supplied
`Authentication-Results` and `Received-SPF` headers. A claimed authentication
service or receiver identifier does not prove that a header was created locally,
so otherwise a remote sender could forge evidence that MilterGuard trusts. Add
these rules to `/etc/postfix/header_checks`:

```text
/^Authentication-Results:/ IGNORE
/^Received-SPF:/ IGNORE
/^X-MilterGuard-(Classification|Score|Confidence|Action|Policy):/ IGNORE
```

Enable the table in `/etc/postfix/main.cf`, merging it with any existing
`header_checks` configuration:

```text
header_checks = regexp:/etc/postfix/header_checks
```

Postfix removes supplied authentication and MilterGuard result headers as it
receives the message. The local authentication filters can then add fresh
results before MilterGuard runs. Do not apply these rules through
`milter_header_checks`, which operates on headers added by Milters.

None of the header checks above are required with MilterGuard's default
`authentication.mode: internal`.

#### Authentication resource limits

`authentication.message_storage` controls how the byte-exact message is kept
until verification completes. The default `hybrid` mode keeps up to
`authentication.memory_message_limit` simultaneous messages in memory and
places additional messages in temporary files without waiting. Its theoretical
maximum memory requirement is approximately `authentication.memory_message_limit ×
milter.max_message_size`, although normal messages are smaller. Use `memory` to retain every
message in memory or `file` to use private temporary files for every message.

`authentication.timeout` bounds queueing plus SPF, DKIM, and DMARC work for one
message. `authentication.max_concurrent` bounds simultaneous verification
operations. Both values must be positive.

## Replay saved email

Mailbox replay lets you test a MilterGuard configuration, AI model, and
detection prompt against a corpus of saved `.eml` files with known expected
outcomes. Use it before enabling enforcement or deploying changes to identify
false positives, missed spam, inconsistent classifications, and excessive
response times without processing the messages as live mail.

The release includes `tools/replay_mailbox.py`, which requires Python 3 and
submits every `.eml` file in a directory directly to a test MilterGuard
instance.

Run a separate test instance of MilterGuard in `enforce` mode on an unused port.
Give its configuration a separate `persistence.database_file` so testing cannot
alter production correspondent, rejection-history, or IP-reputation data. To
prevent learned correspondents and existing IP reputation from bypassing corpus
messages, set `ip_reputation.block_duration` to `0s`,
`ip_reputation.repeat_threshold` to `0`, and `correspondents.use_allowlist` to
`false` in the test configuration. Trusted sender domains and deterministic
attachment, MIME, and sender-domain policies can still act before the AI. For a
test focused only on the model, point `filtering.sender_domain_allowlist` to an
empty file and disable any deterministic policies that the test is not intended
to exercise. The replay tool reports the actual Milter response rather than
only the AI classification.

A test instance in `accept` mode will therefore report every message as
accepted even when MilterGuard recommends rejection. In `enforce` mode, a
message classified as unwanted will still be reported as accepted when its
score is below the rejection threshold defined in the configuration file.

By default, the replay tool reconstructs the SMTP peer IP, client hostname,
HELO identity, and receiving MTA hostname from the saved `Received` headers. It
also derives the envelope sender and recipient from `Return-Path`,
`X-Original-To`, `Delivered-To`, or the visible address headers. Each message
uses a separate Milter connection.

In `internal` authentication mode, MilterGuard ignores saved authentication
results and recalculates SPF, DKIM, and DMARC from the reconstructed SMTP data,
the byte-preserved message, and current DNS records. Supply `--receiver-ip` with
the address of the receiving MTA so the required `{daemon_addr}` macro is
available. Results can differ from those obtained when the message originally
arrived if SMTP details are missing or DNS records and DKIM keys have changed.

In `trusted_headers` mode, the reconstructed MTA hostname allows saved local
authentication results with a trusted authentication-service identifier to be
used. Use this mode only with messages captured from a server whose result
headers you trust. Use `--connection-info synthetic` for a deterministic
loopback identity, or the individual override options shown by `--help`.

Test representative directories and save the JSON Lines results using the
installed mailbox replay script. First set `REPLAY_SCRIPT` to the appropriate
path for the installation method.

For a `.deb` or `.rpm` installation:

```sh
REPLAY_SCRIPT=/usr/share/milterguard/tools/replay_mailbox.py
```

For a `.tar.gz` installation:

```sh
REPLAY_SCRIPT=/usr/local/share/milterguard/tools/replay_mailbox.py
```

Replace the example `--receiver-ip` value with the address on which the mail
server received the original messages. Then run the relevant tests, for example:

```sh
python3 "$REPLAY_SCRIPT" \
  /path/to/legitimate --host 127.0.0.1 --port 8894 \
  --receiver-ip 203.0.113.25 --expected accept \
  | tee legitimate-results.jsonl

python3 "$REPLAY_SCRIPT" \
  /path/to/spam --host 127.0.0.1 --port 8894 \
  --receiver-ip 203.0.113.25 --expected reject \
  | tee spam-results.jsonl

python3 "$REPLAY_SCRIPT" \
  /path/to/scam --host 127.0.0.1 --port 8894 \
  --receiver-ip 203.0.113.25 --expected reject \
  | tee scam-results.jsonl
```

Port 8894 is used above for the separate test instance of MilterGuard.

Add `--dots-on-match` to show one dot per expected result while keeping full
details for mismatches and errors. The final summary is always printed. Omit
this option when saving JSON Lines output for later processing.

Each line records the file, result, expected result, whether they matched,
latency, SMTP rejection detail, reconstructed connection information, and the
envelope addresses used. The final line summarizes the run.

## Remove MilterGuard

Back up `/etc/milterguard` and `/var/lib/milterguard` before removal if their
configuration, learned state, rejection history, or archived messages may be
needed again.

Before uninstalling MilterGuard, remove its socket from `smtpd_milters` in
`/etc/postfix/main.cf`, then check and reload Postfix:

```sh
sudo postfix check
sudo postfix reload
```

Leaving the removed Milter in Postfix's chain can defer mail when
`milter_default_action` is `tempfail`, or cause repeated connection errors when
it is `accept`.

On Debian and Ubuntu, remove the software while preserving its configuration,
data, and service account with:

```sh
sudo apt remove milterguard
```

To remove the software, configuration, data, and service account permanently,
use:

```sh
sudo apt purge milterguard
```

RPM has no separate purge operation. On Red Hat-based systems, including
AlmaLinux, remove the packaged software while preserving generated state under
`/var/lib/milterguard` and the service account with:

```sh
sudo dnf remove milterguard
```

RPM may retain modified configuration as `.rpmsave` files. To remove all
remaining configuration, state, and the service account after `dnf remove`,
inspect any retained files and then run:

```sh
sudo rm -rf /etc/milterguard /var/lib/milterguard
sudo userdel milterguard
sudo groupdel milterguard
```

For a portable `.tar.gz` installation, enter the extracted release directory
and run:

```sh
sudo ./uninstall.sh
```

The portable uninstaller displays the files and data it will delete, requires
explicit confirmation, verifies that the service has stopped, and then asks
whether to remove the service account. It refuses to operate when MilterGuard
is registered as a Debian or RPM package; use the corresponding package-manager
commands above in that case.
