## CORS Filter 
This plugin supports [cross-site](http://en.wikipedia.org/wiki/Cross-origin_resource_sharing) http requests to Jenkins

## Setup
1. Install this plugin from the Jenkins Update center
2. From system configuration page, add cross-site domain's you'd like to allow to request Jenkins resources
3. Add supported methods (GET, PUT, OPTIONS, POST) etc...
4. Enable - Convenient method to enable/disable CORS filter without having to delete the settings for future use.
5. Save

## Configuration as Code (JCasC)

The plugin settings can be managed with the
[Configuration as Code](https://plugins.jenkins.io/configuration-as-code/) plugin under the
`unclassified` section. The descriptor name is `accessControlsFilter`.

```yaml
unclassified:
  accessControlsFilter:
    enabled: true
    allowedOrigins: "https://app.example.com"
    allowCredentials: false
    allowedMethods: "GET, POST, OPTIONS"
    allowedHeaders: "Content-Type, X-Requested-With"
    exposedHeaders: "X-Exposed-Header"
    maxAge: "600"
```

Fields:

- `enabled`: enables or disables the CORS filter.
- `allowedOrigins`: comma-separated list of exact origins (`scheme://host[:port]`, without a trailing
  slash or path). Use `*` for non-credentialed wildcard CORS.
- `allowCredentials`: boolean, defaults to `false`. Enables `Access-Control-Allow-Credentials: true`
  for explicit origins only; it has no effect when `allowedOrigins` contains `*`.
- `allowedMethods`: comma-separated list of methods allowed in preflight responses.
- `allowedHeaders`: comma-separated list of request headers allowed in preflight responses. List
  `Authorization`, `Content-Type`, or other non-simple headers explicitly if the application sends
  them.
- `exposedHeaders`: comma-separated list of response headers exposed to the browser.
- `maxAge`: preflight cache duration in seconds, as a string.

## Security considerations

- `Access-Control-Allow-Credentials` is disabled by default. Enable **Allow Credentials** only when
  the listed origins are fully trusted, as they will be able to send the user's Jenkins credentials
  with cross-origin requests.
- When the allowed origins list contains `*`, the plugin emits the literal
  `Access-Control-Allow-Origin: *` header and never sends `Access-Control-Allow-Credentials`, even
  when **Allow Credentials** is enabled. The request's `Origin` header is not reflected. Configure
  explicit origins if credentialed cross-origin access is required.
- Responses from the filter include `Vary: Origin`.

## Request / Response examples

### Simple GET Request/response

```
GET /api HTTP/1.1
Origin: http://foo.example
Host: bar.other

HTTP/1.1 200 OK
Date: Mon, 01 Jan 2015 00:23:53 GMT
Server: Apache/2.0.61 
Access-Control-Allow-Origin: http://foo.example

[some data]
```

### Non-GET (or POST,PUT etc...) methods

```
OPTIONS /api/json HTTP/1.1
Host: bar.other
Origin: http://foo.example
Access-Control-Request-Method: POST
Access-Control-Request-Headers: X-PINGOTHER

HTTP/1.1 200 OK
Access-Control-Allow-Origin: http://foo.example
Access-Control-Allow-Methods: POST, GET, OPTIONS
Access-Control-Allow-Headers: X-PINGOTHER
Access-Control-Max-Age: 1728000

POST /api/json HTTP/1.1
Host: bar.other
X-PINGOTHER: pingpong
Content-Type: text/json; charset=UTF-8
Referer: http://foo.example/getJobs.html
Origin: http://foo.example

[some data here]

HTTP/1.1 200 OK
Access-Control-Allow-Origin: http://foo.example
Content-Type: text/json

{some json data here}
```
