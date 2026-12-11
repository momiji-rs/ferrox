wrk.method = "OPTIONS"
wrk.headers["Origin"] = "https://app.tenant-48-4.example.com"
wrk.headers["Access-Control-Request-Method"] = "POST"
wrk.headers["Access-Control-Request-Headers"] = "Authorization, Content-Type, X-Request-Id"
