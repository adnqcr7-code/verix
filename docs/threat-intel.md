# Threat intelligence — sources and rules

## Domains (live now, 37,587 known-bad)
- nikolaischunk/discord-phishing-links (MIT), Dogino/Discord-Phishing-URLs,
  OpenPhish community feed. Update: `python -m verix.intelligence.feeds`
- A listed domain = risk 3 evidence about the LINK, never proof about the sender
  (compromised accounts post scam links too).

## Accounts (search by Discord ID, never username alone)
- Usernames change and get copied by impersonators; the immutable user ID is the key.
- Registry entries require source + evidence URL + reason + date + status.
  No evidence, no entry. Appeals remove/annotate entries.
- Verdicts: "Flagged by <source>" or "No reports found — not a guarantee".
  Never "100% scammer" / "50-50": absence of a report is absence of data.
- Trusted structured sources to plug in with API keys (apply, don't scrape):
  AntiScammer (antiscammer.app), BeSafe Network, Report Raiser.
  YouTube creators (e.g. NTTS) are technique intelligence — their scam patterns
  go into detection rules; people they name do NOT go into the registry without
  an ID + evidence from a structured source.
