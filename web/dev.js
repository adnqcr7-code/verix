// Local test harness. No remote database, Discord interactions or admin access.
"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const headers = require("./vercel.json").headers[0].headers;
for (const key of Object.keys(process.env))
  if (/^(KV_REST_API_|UPSTASH_REDIS_REST_)/.test(key)) delete process.env[key];
process.env.VERIX_ALLOW_MEMORY_STORE = "1";
const routes = new Map(["discord","search","v1/lookup","v1/report","v1/appeal"].map(route =>
  ["/api/" + route, require("./api/" + route)]));
const types = {".svg":"image/svg+xml",".html":"text/html",".css":"text/css",".js":"text/javascript",".mjs":"text/javascript"};
http.createServer((req, res) => {
  for (const {key, value} of headers) res.setHeader(key, value);
  const route = req.url.split("?")[0];
  if (routes.has(route)) {
    res.status = code => { res.statusCode = code; return res; };
    res.json = obj => { res.setHeader("Content-Type","application/json"); res.end(JSON.stringify(obj)); };
    return routes.get(route)(req,res);
  }
  const file = route === "/" ? "/index.html" : route;
  const type = types[path.extname(file)];
  if (type && /^\/[\w.-]+$/.test(file) && fs.existsSync(__dirname + "/public" + file)) {
    res.setHeader("Content-Type", type + "; charset=utf-8");
    if (file.endsWith(".html")) {
      const html = fs.readFileSync(__dirname + "/public" + file, "utf8");
      return res.end(html.replace(/<body[^>]*>/, '$&<aside class="preview-note">Local preview · Use fictional data only. Reports disappear on restart.</aside>'));
    }
    return fs.createReadStream(__dirname + "/public" + file).pipe(res);
  }
  res.writeHead(404).end();
}).listen(4180, "127.0.0.1");
