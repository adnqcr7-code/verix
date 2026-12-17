// English triage heuristics. Scores prioritize review and are not probabilities.
// Each family counts once, even when the same message is pasted repeatedly.
const rules = [
  [75, 'Requests a private sign-in code or session secret', /\b(?:forward|dm|send|share|reply with|read (?:me|back)|paste|give|tell)\b[^.!?;\n]{0,38}\b(?:otp|(?:2fa|mfa|one[ -]time|authenticator|backup|sms|login|6[ -]digit) (?:pass)?code|session token|session cookie)\b/],
  [75, 'Purported support requests remote device access', /\b(?:support|help ?desk|admin|moderator|security team|account recovery)\b.{0,96}\b(?:install|open|run|download|grant|allow)\b.{0,22}\b(?:anydesk|teamviewer|remote access|remote desktop|quick assist)\b/],
  [35, 'Offers free Discord Nitro', /\b(?:free (?:discord )?nitro|claim (?:your )?(?:discord )?nitro)\b/],
  [40, 'Requests a QR code scan', /\bscan\b.{0,24}?\bqr(?: code)?\b/],
  [45, 'Claims an accidental report', /\b(?:accidentally reported you|reported you (?:by (?:accident|mistake)|accidentally))\b/],
  [25, 'Directs you to message a moderator', /\b(?:dm|add|message|contact) (?:this |the |a )?(?:discord |steam )?(?:admin|moderator|support agent)\b/],
  [60, 'Requests a secret or verification code', /\b(?:send|give|share|tell|forward|enter|confirm|provide|reply with|need|submit)\b.{0,38}?\b(?:otp|password|passcode|(?:login|verification|security|one[ -]?time|2fa|sms) code|seed phrase|recovery phrase|private key|card pin)\b/],
  [40, 'Asks for payment using gift cards or cryptocurrency', /\b(?:buy|send|pay|purchase|transfer|deposit|load|use)\b.{0,42}?\b(?:gift ?cards?|itunes cards?|bitcoin|btc|crypto(?:currency)?|usdt|ethereum)\b/],
  [45, 'Requests an upfront fee or deposit', /\b(?:up[ -]?front|advance|release|processing|activation|clearance|refundable|withdrawal) (?:fee|payment|deposit)\b|\bpay\b.{0,25}?\bto (?:unlock|release|claim|receive|withdraw)\b/],
  [40, 'Requests remote access', /\b(?:download|install|open|run) (?:the )?(?:anydesk|teamviewer|remote desktop)\b|\b(?:give|grant|allow) (?:me |us )?remote access\b/],
  [35, 'Promises guaranteed gains', /\b(?:guaranteed? (?:\d+% )?(?:profits?|returns?|income)|risk[ -]?free investment|double your (?:money|investment))\b/],
  [25, 'Offers a prize or winnings', /\b(?:you(?: have|'ve)? won|claim your (?:prize|reward|winnings)|lottery winner)\b/],
  [20, 'Threatens account restriction', /\b(?:account|card|wallet)\b.{0,36}?\b(?:suspended|locked|blocked|disabled|closed|deactivated)\b/],
  [20, 'Requests account or identity verification', /\b(?:verify|confirm|update|validate) (?:your |the )?(?:identity|account|billing|bank details|payment details)\b/],
  [25, 'Pressures the recipient to keep a secret', /\b(?:keep (?:it|this) (?:a secret|between us|confidential)|(?:do not|don't) tell anyone)\b/],
  [15, 'Creates time pressure', /\b(?:urgent(?:ly)?|immediately|final warning|act now|right now|within \d+ (?:minutes?|hours?))\b/],
]

const shorteners = new Set(['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'rb.gy', 'cutt.ly'])
const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)$/i

export function analyze(text) {
  const input = text.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '')
    .replace(/\[\.\]/g, '.').replace(/\bhxxp(s?):/gi, 'http$1:').replace(/’/g, "'")
  const signals = []
  const ids = new Set()
  let score = 0
  function flag(points, reason) {
    if (!signals.includes(reason)) {
      signals.push(reason)
      score += points
    }
  }
  function add(value) {
    if (value.length <= 254 && ids.size < 32) ids.add(value)
  }

  // Parse locally. Discard paths, query strings, fragments and embedded credentials.
  const withoutMentions = input.replace(/<@!?(\d{17,19})>/g, (_, id) => {
    add(id)
    return ' '
  })
  const body = withoutMentions.replace(/https?:\/\/[^\s<>"']+|[^\s<>"']+/giu, token => {
    const item = token.replace(/^[([<]+|[!?.,:;)\]]+$/g, '')
    const explicit = /^https?:\/\//i.test(item)
    if (!explicit) {
      if (/^\d{17,19}$/.test(item)) {
        add(item)
        return ' '
      }
      if (/^@[\w.]{2,32}$/.test(item)) {
        add(item.toLowerCase())
        return ' '
      }
      const mail = /^[\w.+%-]{1,64}@([^@]+)$/.exec(item)
      if (mail && domain.test(mail[1])) {
        return ' '
      }
      if (!domain.test(item.split(/[/?#]/, 1)[0])) return token
    }
    let url
    try { url = new URL(explicit ? item : 'https://' + item) }
    catch { return explicit ? ' ' : token }
    const host = url.hostname.replace(/^www\.|\.$/g, '')
    const profile = /^\/users\/(\d{17,19})\/?$/.exec(url.pathname)
    if (host === 'discord.com' && profile) add(profile[1])
    if (domain.test(host) || /^\d+\.\d+\.\d+\.\d+$/.test(host)) add(host)
    if (url.username || url.password) flag(35, 'Link contains embedded login details')
    if (shorteners.has(host)) flag(10, 'Shortened link hides its destination')
    if (host.includes('xn--')) flag(10, 'Internationalized domain warrants a spelling check')
    return ' '
  })
  const clauses = body.toLowerCase().replace(/\s+/g, ' ').split(/[.!?;]|\b(?:but|however)\b/)
  for (const [points, reason, pattern] of rules) {
    if (clauses.some(line => {
      const match = pattern.exec(line)
      return match && !/\b(?:never|don't|do not|won't|shouldn't|avoid) (?:\w+ ){0,3}$/.test(line.slice(0, match.index))
    })) flag(points, reason)
  }
  return {score: Math.min(score, 100), signals, indicators: [...ids]}
}
