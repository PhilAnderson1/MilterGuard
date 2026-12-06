# MilterGuard

<p align="center">
  <img src="assets/milterguard-logo.png"
       alt="MilterGuard — A shrewd eye for unwanted email"
       width="80%">
</p>

[![CI](https://github.com/PhilAnderson1/MilterGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/PhilAnderson1/MilterGuard/actions/workflows/ci.yml)

MilterGuard provides simple, effective spam and scam filtering for Postfix mail
servers. It’s designed to be easy to install, straightforward to configure and
immediately effective.

[Quick start](QUICKSTART.md) · [Operating guide](OPERATING_GUIDE.md) · [Latest release](https://github.com/PhilAnderson1/MilterGuard/releases/latest)

## How it works

MilterGuard is built from the ground up to use the reasoning and deductive
capabilities of modern AI to identify spam and scams through the meaning, intent
and context of each email. Unwanted mail can be rejected during SMTP delivery,
before it reaches the recipient’s inbox.

MilterGuard checks sender authentication and gives the AI both visible and
concealed message content, helping it identify deceptive emails and attempts
to evade filtering. With a vision-capable model, it can also read text embedded
in images.

## Who is MilterGuard for?

MilterGuard is intended for administrators of personal, family or small-business
self-hosted mail servers who want straightforward spam and scam protection
without managing a complex filtering system or training a spam classifier. It
has been tested with Postfix but is designed to work with any mail server that
supports the Sendmail Milter protocol.

## Features

- **Simple installation:** a single self-contained executable, with no additional
  libraries or separate database service to install.
- **AI model choice:** use a hosted AI service, or keep message analysis on your
  own hardware with a local model.
- **No spam/ham training required:** start filtering without assembling a
  training dataset.
- **Automatic sender trust and IP blocking:** learns trusted senders and blocks
  repeat offenders.
- **Email administration:** manage sender lists and review rejected messages by
  email.
- **Safe evaluation:** review decisions in accept mode before enabling rejection.
- **Image analysis:** examine content embedded in images with a vision-capable
  model.
- **Basic attachment protection:** block executable attachments, including those
  inside supported archives. This does not replace a full antivirus engine.

## Requirements

MilterGuard requires:

- A Linux mail server whose MTA supports the Sendmail Milter protocol. Postfix
  is tested and documented.
- Access to a compatible AI service or local model server.

The supplied packages and archive are for x86-64 Linux. The documented
installation uses systemd.

## Install

Download the appropriate installation file from the
[latest release](https://github.com/PhilAnderson1/MilterGuard/releases/latest).
Replace `VERSION` below with the release number without its leading `v`.

On Red Hat-based systems, including AlmaLinux:

```sh
sudo dnf install ./milterguard-VERSION-1.x86_64.rpm
```

On Debian and Ubuntu:

```sh
sudo apt install ./milterguard_VERSION_amd64.deb
```

On other Linux systems, use the portable archive:

```sh
tar -xzf milterguard-vVERSION-linux-amd64.tar.gz
cd milterguard-vVERSION-linux-amd64
sudo ./install.sh
```

The supplied configuration uses OpenRouter; add your API key to get started.
Follow the [Quick Start](QUICKSTART.md) to connect MilterGuard to Postfix,
check its decisions in accept mode, and enable rejection.

## Production performance — two-month evaluation

Between 30 September and 4 December 2026, MilterGuard processed
2,769 inbound messages on a single production mail server.

| Metric | Month 1 | Month 2 | Overall |
|---|---:|---:|---:|
| Messages processed | 1,189 | 1,580 | 2,769 |
| Accepted | 397 | 434 | 831 |
| Rejected | 792 | 1,146 | 1,938 |
| False positives | 1 | 0 | 1 |
| False negatives | 3 | 7 | 10 |
| Legitimate mail accepted | 99.75% | 100% | **99.88%** |
| Overall filtering accuracy | 99.66% | 99.56% | **99.60%** |

Only one of 822 legitimate messages was incorrectly rejected, giving a
legitimate-mail acceptance rate of **99.88%** and a false-positive rate of
**0.12%**.

Testing used Qwen3.6-35B-A3B through OpenRouter, with automatic
learning of trusted correspondents enabled.

### Second-month efficiency and operating costs

- 64.3% of accepted messages were handled by the automatically
  maintained correspondent whitelist.
- 20.2% of rejections were based on IP reputation.
- 44.2% of all inbound messages were handled without AI content
  classification.
- OpenRouter API charges for the period: **$0.41**.
- API cost per 1,000 inbound messages: **$0.26**.
- Projected annual API cost at this traffic level: approximately $5.

As MilterGuard accumulates knowledge of trusted correspondents
and malicious IP addresses, fewer messages require AI evaluation,
reducing ongoing inference costs.

These are early production observations from a single mail server,
not a controlled or comparative benchmark. Evaluation is ongoing.

## Documentation

- [Quick Start](QUICKSTART.md): installation and initial setup.
- [Operating Guide](OPERATING_GUIDE.md): configuration, administration and maintenance.
- [Example configuration](configs/milterguard.yaml): annotated settings.

## Build and install from source

Building requires Go 1.27.4 or later:

```sh
git clone https://github.com/PhilAnderson1/MilterGuard.git
cd MilterGuard
make
sudo ./packaging/install.sh
```

The installer preserves existing configuration files and enables the systemd
service without starting it. Continue with the
[Quick Start](QUICKSTART.md) to configure and activate MilterGuard.

## License

MilterGuard is available under the [MIT License](LICENSE). Licences and notices
for software incorporated into the compiled binary are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
