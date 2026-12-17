const test=require("node:test");
const assert=require("node:assert/strict");
const {validateReportInput}=require("./lib/network");
const {suggest,sensitive}=require("./public/report-checks");
const report={discord_id:"803511102246789123",reason_category:"qr_scam",
  description:"I saw a QR code that promised a free gift yesterday.",
  evidence_url:"https://example.org/redacted",perspective:"witness"};
test("community perspective is optional, private and constrained",()=>{
  assert.equal(validateReportInput(report).value.perspective,"witness");
  assert.ok(!validateReportInput({...report,perspective:"admin"}).ok);
  assert.equal(suggest(report.description),"qr_scam");
});
test("redaction prompts and server checks protect credentials",()=>{
  for(const text of ["OTP 123456","password: synthetic","https://example.org/a?token=synthetic"]){
    assert.ok(sensitive(text));
    assert.ok(!validateReportInput({...report,description:report.description+" "+text}).ok);
  }
  assert.ok(validateReportInput(report).ok);
});
