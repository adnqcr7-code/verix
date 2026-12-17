import test from 'node:test'
import assert from 'node:assert/strict'
import { analyze } from './public/engine.mjs'

test('normalizes identifiers without retaining link secrets', () => {
  const result = analyze('Contact @River via Help@EXAMPLE.COM or +1 (202) 555-0123. hxxps://www.Shop[.]example/path?token=private https://shop.example')
  assert.deepEqual(result.indicators, ['@river','shop.example'])
  assert.equal(result.score, 0)
})
test('suspicion requires evidence beyond identity', () => {
  for (const message of ['@example','https://example.org','Your verification code is 123456. Never share your password.', 'Do not send me your OTP.', 'https://example.com/urgent']) {
    assert.equal(analyze(message).score, 0)
  }
})
test('signals combine and repeat messages cannot inflate a family', () => {
  const message = 'URGENT! Your account is locked. Send me your verification code.'
  const result = analyze(message)
  assert.ok(result.score >= 70)
  assert.equal(result.signals.length, 3)
  assert.deepEqual(analyze((message+' ').repeat(5)), result)
  assert.equal(analyze(message + ' Buy gift cards.').score, 100)
})
test('flags hidden destination while excluding userinfo', () => {
  const {indicators, score} = analyze('https://service.example:secret@destination.example/a')
  assert.deepEqual(indicators, ['destination.example'])
  assert.ok(score >= 30)
})
test('detects invisible character splits and bounds identifiers', () => {
  assert.ok(analyze('Pay in bit\u200bcoin. Guaranteed returns!').score >= 70)
  assert.equal(analyze(Array.from({length:100},(_,i)=>'@name'+i).join(' ')).indicators.length,32)
})

test('Discord mentions and profile IDs are deduplicated without taking channel IDs', () => {
  const id = '123456789012345678'
  const result = analyze('I accidentally reported you! DM this moderator <@!' + id + '> https://discord.com/users/' + id + ' https://discord.com/channels/123456789012345678/987654321098765432')
  assert.deepEqual(result.indicators, [id, 'discord.com'])
  assert.equal(result.score, 70)
  assert.ok(analyze('Free Nitro! Scan this QR code').score >= 70)
})

test('recognizes support impersonation and requests for login secrets', () => {
  for (const text of ['Helpdesk here, please run Quick Assist', 'Forward the 2FA code', 'Send the session cookie']) {
    assert.ok(analyze(text).score >= 70, text)
  }
  for (const text of ['Never send your 2FA code', 'I use Quick Assist at work', 'Send me the source code']) {
    assert.equal(analyze(text).score, 0)
  }
})
