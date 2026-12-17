"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { checkHeaders, safeShape } = require("./lib/request-guard");

const browser = {
  host: "verix.example",
  origin: "https://verix.example",
  "sec-fetch-site": "same-origin",
  "content-type": "application/json; charset=UTF-8",
};

test("same-origin JSON and server clients are supported", () => {
  assert.equal(checkHeaders(browser), null);
  assert.equal(checkHeaders({}), null);
  assert.equal(checkHeaders({"content-type":"APPLICATION/JSON"}), null);
  assert.ok(safeShape({ids:Array(100).fill("12345678901234567")}));
});

test("rejects foreign browser writes and ambiguous content", () => {
  for (const patch of [{origin:"null"}, {origin:"https://other.example"},
                       {"sec-fetch-site":"same-site"}, {"sec-fetch-site":"cross-site"}])
    assert.equal(checkHeaders({...browser,...patch})[0],403);
  for (const patch of [{"content-type":"text/plain"}, {"content-type":undefined},
                       {"content-encoding":"gzip"}])
    assert.equal(checkHeaders({...browser,...patch})[0],415);
});

test("rejects dangerous keys and excessive nesting, not ordinary evidence text", () => {
  assert.equal(safeShape(JSON.parse('{"ids":[{"__proto__":true}]}')),false);
  assert.equal(safeShape({a:{constructor:{}}}),false);
  assert.equal(safeShape({a:[[[{}]]]}),false);
  assert.ok(safeShape({description:"They sent me the text __proto__"}));
});

test("evidence links must use public-looking HTTPS hosts without credentials", () => {
  const {safeHttpsUrl} = require("./lib/security");
  for (const url of ["https://127.0.0.1/a", "https://localhost/a", "https://[::1]/",
    "https://user@verix.example/", "https://verix.example/\u202eabc", "http://verix.example/"])
    assert.equal(safeHttpsUrl(url), null);
  assert.equal(safeHttpsUrl("https://verix.example/case?a=1"), "https://verix.example/case?a=1");
});

test("handler rejects browser cross-origin and malformed posts before storage", async () => {
  for (const endpoint of ["report", "lookup", "appeal"]) {
    const handler = require("./api/v1/" + endpoint);
    const res = {setHeader(){},status(code){this.code=code;return this;},json(){this.writableEnded=true;}};
    const request = {
      method:"POST", headers:{...browser, "sec-fetch-site":"cross-site", "x-real-ip":"192.0.2.1"},
      async *[Symbol.asyncIterator]() { yield Buffer.from('{"constructor":true}'); }
    };
    await handler(request, res);
    assert.equal(res.code, 403);
    request.headers["sec-fetch-site"] = "same-origin";
    res.writableEnded = false;
    await handler(request, res);
    assert.equal(res.code, 400);
  }
});
