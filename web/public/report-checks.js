"use strict";
// Use the same checks before transmission and before server-side storage.
function sensitive(value) {
  const text=String(value||"").normalize("NFKC").replace(/[\u200b-\u200f\ufeff]/g,"");
  return /\b(?:password|passcode|token|api[_ -]?key|secret)\s*[:=]\s*[^\s]{4,}|\b(?:otp|code|pin)\s*(?:is|[:=])?\s*\d{4,8}\b|discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/|[?&](?:access_token|password|token|api_key|auth|signature)=|https?:\/\/[^/\s]+:[^/\s]+@/i.test(text);
}
function suggest(text){
  const rules=[
    ["qr_scam",/\bqr\b/i],["account_theft",/\b(?:otp|password|verification code|sign.in code|2fa|session token)\b/i],
    ["malware",/\b(?:download|\.exe|install|malware|anydesk)\b/i],
    ["fake_giveaway",/\b(?:nitro|giveaway|prize|free gift|winner)\b/i],
    ["payment_scam",/\b(?:deposit|transfer|payment|gift cards?|bitcoin|usdt|crypto)\b/i],
    ["impersonation",/\b(?:pretended|impersonat\w*|fake support|moderator|admin)\b/i],
    ["phishing",/\b(?:phishing|login page|verify account|suspicious link)\b/i]
  ];
  return rules.find(([,pattern])=>pattern.test(text))?.[0]||"";
}
if(typeof module!=="undefined")module.exports={sensitive,suggest};
