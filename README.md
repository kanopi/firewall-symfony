# kanopi/firewall-symfony

A Symfony bundle for [`kanopi/firewall`](https://github.com/kanopi/firewall). It evaluates
every request in a `kernel.request` listener and turns the verdict into a `Response`.

> **This is not `security.firewalls`.**
> SecurityBundle has owned the word "firewall" since Symfony 2, and there it means an
> *authentication zone* — a pattern, a user provider, a set of authenticators. This bundle
> refuses hostile traffic: bad IPs, bad user agents, request floods, CRS signature matches.
> Two unrelated things called the same thing in one `config/packages/` directory is a trap
> that springs at the worst possible moment, so everything here is vendor-qualified:
> the config root is `kanopi_firewall`, every service id starts `kanopi_firewall.`, and the
> commands live under `kanopi:firewall:`, each with a short `kfw:` alias.

**New here?** [QUICKSTART.md](QUICKSTART.md) goes from `composer require` to a firewall
that is enforcing, in about fifteen minutes, with the observe-first path that keeps you
from finding your false positives in production. This README is the reference behind it.

## Why a bundle rather than three lines in `public/index.php`

The library's own docs suggest calling `Firewall::create([...])->evaluate()` from the front
controller, before the kernel boots. That works, and it has two problems a bundle exists to
fix.

**Trusted proxies are not applied yet.** `Kernel::preBoot()` is what calls
`Request::setTrustedProxies()` from your `framework.trusted_proxies`. Anything running
before the kernel boots reads an unfiltered `getClientIp()` — so behind a CDN every visitor
arrives as the CDN, every IP allowlist matches nobody, and every per-IP rate limit counts
the whole internet into one bucket. A `kernel.request` listener runs strictly after
`preBoot()`, so this cannot happen.

**`evaluate()` calls `exit()`.** In the library's default `block` mode it writes its own
response and exits. Inside a kernel that skips `kernel.terminate`, abandons whatever the
runtime was going to flush, and under a worker runtime takes the worker down with it. The
bundle forces the library into `exception` mode and translates what it throws — and there
is no configuration that turns that off, because `kanopi_firewall.mode` does not offer
`block` as a value.

## Installation

```bash
composer require kanopi/firewall-symfony
```

Without Symfony Flex, register the bundle:

```php
// config/bundles.php
return [
    // …
    Kanopi\FirewallBundle\KanopiFirewallBundle::class => ['all' => true],
];
```

Point it at the `firewall.yml` you already have:

```yaml
# config/packages/kanopi_firewall.yaml
kanopi_firewall:
    config_files:
        - '%kernel.project_dir%/config/firewall.yml'
```

That is the whole minimum. Everything below has a working default.

> **Paths inside `firewall.yml` are not Symfony parameters.** That file is parsed by the
> library, which has never heard of `%kernel.project_dir%` — write it there and you get a
> literal directory with a `%` in its name. Relative paths work and resolve against the
> file's own directory, so `storage_file: ../var/firewall/blocked.data` from
> `config/firewall.yml` is the idiomatic form. Symfony parameters *do* resolve in
> `config_files`, `settings` and `overrides`, because those are Symfony configuration.

Nothing to write yet? `bin/console kanopi:firewall:init --platform=drupal --mode=log`
writes a starter file.

## Modes

`kanopi_firewall.mode` has three values, and none of them can `exit()`.

| Mode | Library mode | What happens |
|---|---|---|
| `enforce` *(default)* | `exception` | A matched request is refused. |
| `observe` | `log` | Everything is evaluated and logged; nothing is refused, nothing is written to storage, nobody is banned. |
| `disabled` | — | The listener returns immediately and the firewall is never built. |

`observe` maps to the library's own `log` mode rather than to "run `enforce` and swallow
the exception", because those are not the same thing: in `exception` mode the library calls
`block()` *before* it throws, which records the offense and applies `blocking_escalation`.
A dry-run built that way would quietly ban the addresses it was only supposed to watch.

**`observe` evaluates nothing on a CLI SAPI.** `Firewall::evaluate()` returns `true`
immediately when `PHP_SAPI === 'cli'` for every mode but `exception`. That is right for
Drush and cron and wrong for RoadRunner and Swoole, which serve HTTP from the `cli` SAPI.
The bundle cannot fix it from outside the library, so it says so once per process at
`warning` level. `enforce` is unaffected. (`php -S`, PHP-FPM, mod_php and FrankenPHP's
non-worker mode all report something other than `cli` and are fine.)

## Configuration reference

```yaml
kanopi_firewall:
    # enforce | observe | disabled
    mode: enforce

    # Existing kanopi/firewall YAML, merged in order.
    config_files:
        - '%kernel.project_dir%/config/firewall.yml'

    # An inline library configuration array, merged after config_files.
    # Passed through verbatim — this bundle does not re-declare the library's
    # plugin schema, so anything the library understands works here.
    settings: {}

    # PropertyAccess bracket paths, applied last.
    # [global][mode] is reserved; use kanopi_firewall.mode.
    overrides:
        '[global][banning_status_code]': 403

    # Where FileStorage keeps the block list. See "Where the block list lives".
    storage_file: '%env(resolve:FIREWALL_STORAGE_FILE)%'

    # auto | true | false. See "Trusted proxies" below.
    behind_proxy: auto

    # fail_closed | fail_open. What to do when Firewall::create() throws.
    on_startup_failure: fail_closed

    # plain | http_exception. See "The blocked response" below.
    blocked_response: plain

    listener:
        priority: 250
        only_main_requests: true

    challenge:
        secret: '%env(FIREWALL_CHALLENGE_SECRET)%'
        provider: math
        path: /_firewall/challenge
        cookie_name: ~      # the YAML's, else fw_challenge_pass
        cookie_path: ~      # the YAML's, else /
        header_name: X-Firewall-Challenge
        audience: ~
        provider_options: {}   # e.g. { max_attempts: 3 } for math
        cookie:
            path: ~         # deprecated: use cookie_path
            domain: ~
            secure: true
            http_only: true
            same_site: strict

    logging:
        # replace | merge | off
        mode: replace
        channel: kanopi_firewall

    profiler:
        # auto follows %kernel.debug%
        enabled: auto
        collect_health: true

    commands:
        enabled: true
        bin_dir: ~        # defaults to %kernel.project_dir%/vendor/bin
        timeout: 300.0
```

`secret`, `provider`, `audience`, `cookie_name` and `cookie_path` default to `~`, which
leaves whatever your `firewall.yml` and the presets it includes already set. That matters
for `cookie_name` on Pantheon: kanopi/firewall 2.39's `challenge-pantheon` preset names the
pass cookie `STYXKEY_fw_challenge_pass`, because Pantheon's CDN strips every cookie
without that prefix. Set `cookie_name` here only to override the YAML; an empty string
turns cookie delivery off. `path` and `header_name` are always written down into the
library configuration, because the listener holds the path as a plain string and that is
only safe if the library cannot be reading a different one.

`cookie_path` (kanopi/firewall 2.40) is the path the pass cookie is sent on. The library
decides it for each pass and the bundle sets the cookie where the library said: the
configured path, or `/` when the page the visitor is going back to is outside it, with a
warning in the log naming the page. Without that fallback the pass would never come back
to that page, and the visitor would be challenged on every request. A path the library
would refuse (relative, or holding a space, comma or semicolon) fails at `cache:clear`.
`cookie.path` is deprecated: it set the cookie's path with no fallback. If you set it, it
is forwarded as `cookie_path` until you rename it; `cookie_path` wins if both are set.

`config_files` and `settings` are two inputs to one merge, not alternatives. Files come
first, then `settings`, then `storage_file`, then `overrides` — so an environment-specific
`config/packages/prod/kanopi_firewall.yaml` can adjust a shared `firewall.yml` without
copying it.

Maps merge key by key. **Lists replace** (kanopi/firewall 2.38): a list set in two inputs
is the later one's, not both joined, the same as a `configs:` include. So
`settings: { global: { trusted_proxies: [10.0.0.0/8] } }` replaces the proxies
`firewall.yml` named rather than adding to them, and `lockdown_allow: []` clears the
allowlist. Root `plugins:` is the exception and still appends, so a rule in `settings` is
added to the file's rules. Before 2.38 separate inputs appended every list; if you relied
on two inputs each adding to one list, move the whole list into one of them.

### Library settings worth knowing

Everything the library reads passes through `firewall.yml` or `settings` untouched. A few
newer ones change what a visitor sees or what the bundle has to do:

| Setting | Since | What it does here |
|---|---|---|
| `global.block_page`, `global.lockdown_page` | 2.37 | A block or a lockdown is an HTML page instead of a line of text. See [The blocked response](#the-blocked-response). |
| `global.banning_json` | 2.37 | A client whose first `Accept` preference is JSON gets `{"error":"blocked",…}`. |
| `challenge.page` | 2.37 | The interstitial's `lang`, `title`, `heading`, `intro`, `button`, `error_message`, `styles` and `stylesheet`. The bundle serves the library's rendering, so it applies as is. |
| `global.reverse_dns` | 2.38 | Sends crawler verification lookups to a DNS-over-HTTPS provider (`cloudflare`, `google`, or your own) with a time limit. Opt-in, and it sends visitors' addresses' reverse-DNS names to that provider. Needs PHP's `curl` extension. |

### Presets to know about

Include presets from `firewall.yml` with `configs: ["{presets_dir}/<name>.yml"]`.

Every rule in a shipped preset is named after its file (kanopi/firewall 2.40):
`ai-crawlers`, `wordpress`, `malicious-requests` and so on. The logged `plugin_name`, the
metric `rule` label and the rule the profiler panel names say which preset matched instead of `Url`, `VulnerabilityScore` or `RateLimit`.
Matched traffic is unchanged. Update any dashboard, alert or log query that filters on the
old values; rows already written keep them. A rule of your own with one of those names now
draws the library's duplicate-name warning.

- **`challenge-pantheon.yml`** (2.39): sets `challenge.provider: altcha` and
  `challenge.cookie_name: STYXKEY_fw_challenge_pass`, and adds no rules. Pantheon's CDN
  strips every cookie without the `STYXKEY_` prefix, so without it a visitor who solves a
  challenge is challenged again forever. Include it beside `storage-pantheon.yml` if you
  have challenge rules, still set `challenge.secret` from the environment, and leave
  `kanopi_firewall.challenge.cookie_name` unset so the preset's name is the one used.
  Pantheon's CDN also keys its cache on a `STYXKEY_` cookie's value, so a visitor carrying
  a pass misses the cache on every page until it expires. Set `challenge.cookie_path`
  (2.40) to where your challenge rules are, such as `/search`, and the pages outside it
  stay cached.
- **`headless-browsers.yml`** (2.39): refuses Lightpanda, HeadlessChrome and PhantomJS by
  user agent, without banning the address. Opt-in.
- **`honeypot.yml`**: paths no legitimate client fetches (credentials, keys, dumps). A
  request for one is served normally and the client is refused from its next request.
  Allowlist your own scanners first.
- **`logging-pantheon.yml` is retired** (2.39). It wrote to Pantheon's slow `/files`
  filesystem on every request. It still loads, configures nothing, and warns;
  `kanopi:firewall:status`, `kanopi:firewall:config` and the profiler panel show the
  warning. Remove the include, and see [Logging](#logging) for what to use instead.

### Where the block list lives

The starter `firewall.yml` stores blocks at
`%env(default:/tmp/firewall-blocked.data:FIREWALL_STORAGE_FILE)%`, and nothing in a Symfony
application defines that variable. So unless you do something, the block list is in `/tmp`,
which is cleared on reboot and on some hosts is private to each process.

For file storage, `kanopi:firewall:init` takes care of it:

```dotenv
# .env
###> kanopi/firewall-symfony ###
FIREWALL_STORAGE_FILE="%kernel.project_dir%/var/firewall/blocked.data"
###< kanopi/firewall-symfony ###
```

```yaml
# config/packages/kanopi_firewall.yaml
kanopi_firewall:
    storage_file: '%env(resolve:FIREWALL_STORAGE_FILE)%'
```

It also creates `var/firewall/`, because the library creates the file but not its directory.
It never overwrites an existing value, and `--no-env` skips all three.

This is the pattern DoctrineBundle uses for `DATABASE_URL`: `.env` is committed, so it can't
hold an absolute path, and `resolve:` turns `%kernel.project_dir%` into one. The two halves
only work together. A `%kernel.project_dir%` value that reaches the library without
`storage_file` is used as a literal directory name, and `kanopi:firewall:doctor` reports it
as an error. The doctor also shows where the block list actually is, and warns when that's
the temp directory, a directory that doesn't exist, or a relative path from Symfony
configuration (which has no file to be relative to).

`storage_file` is applied as a config input rather than an override, so the native block
commands read the same file the site writes, whichever directory `bin/console` runs from.

### Database or Redis storage

The starter file for `--storage=database` or `--storage=redis` reads `DB_HOST`, `DB_USER`,
`REDIS_HOST` and friends. In a Symfony application, point it at the connection you already
have instead. `%env()%` in `firewall.yml` is resolved by the library, which reads the same
`$_SERVER` that Symfony's Dotenv fills, so the app's own variables work there:

```yaml
# config/firewall.yml
storage:
  type: "Kanopi\\Firewall\\Storage\\DatabaseStorage"
  config:
    connection:
      dsn: "%env(DATABASE_URL)%"
```

```yaml
storage:
  type: "Kanopi\\Firewall\\Storage\\RedisStorage"
  config:
    instance: "%connection(redis)%"

connections:
  redis: "%env(REDIS_URL)%"
```

One set of credentials, rotated in one place. A named connection (`connections:`,
kanopi/firewall 2.33) is also how a storage backend and a log handler share one client
rather than opening two. The library's `docs/configuration/connections.md` has the rest.

## Listener priority

Default **250**, on `kernel.request`. Relative to what Symfony registers on the same event:

| Priority | Listener | Why we sit where we do |
|---|---|---|
| 256 | `ValidateRequestListener` | A malformed `Host` is the framework's to reject. |
| **250** | **this bundle** | |
| 128 | `SessionListener` | A blocked bot starts no session. |
| 32 | `RouterListener` | See below. |
| 8 | Security's `Firewall` | No authentication for traffic that is not getting through. |

Running above `RouterListener` is not a preference, it is the fix for a lockout. The
challenge submission path is deliberately **not a route**. If the router got there first it
would 404 the POST before this listener saw it, and a challenged visitor would be served
the interstitial forever with nothing anywhere saying why. Priority alone guarantees it: no
route to register, nothing to exclude from your routing.

If you lower `listener.priority` below 32, you break that. Nothing will tell you.

## Trusted proxies

Every rule reads `$request->getClientIp()`. Set `framework.trusted_proxies` and the bundle
does the rest:

```yaml
framework:
    trusted_proxies: '%env(TRUSTED_PROXIES)%'
    trusted_headers: ['x-forwarded-for', 'x-forwarded-proto']
```

`behind_proxy: auto` (the default) asserts `global.behind_proxy: true` to the library when
the kernel has actually applied a proxy list, which silences the library's per-request
warning. When no proxy is configured it asserts **nothing** — deliberately. "Nobody
configured proxies" and "there is no proxy" are indistinguishable from inside the process,
and only one of them is safe. If you know there is nothing in front of the deployment, say
so:

```yaml
kanopi_firewall:
    behind_proxy: false
```

To make a missing proxy list fail the deploy rather than warn, use the library's own
setting: `global.require_trusted_proxies: true` in your `firewall.yml`, or
`overrides: { '[global][require_trusted_proxies]': true }`.

This is resolved at runtime rather than while the container is built, and the reason is
worth knowing if you ever reach for the parameter yourself: FrameworkBundle's *default* for
`kernel.trusted_proxies` is the literal, unresolvable string
`%env(default::SYMFONY_TRUSTED_PROXIES)%`. It looks configured and is not.

## When the firewall cannot start

`Firewall::create()` throws for a bad `challenge.secret`, an unresolvable provider, an
unreachable database, an unwritable storage path. The library's docs are explicit that
fail-open versus fail-closed is the integrator's decision; `on_startup_failure` is where
you make it.

- `fail_closed` *(default)* — the exception propagates, and the request becomes a 500.
  Right wherever serving unfiltered traffic is worse than serving an error.
- `fail_open` — logged at `critical`, and the request is served unfiltered. Reasonable only
  for public, low-risk content, and only if that alert actually pages someone.

Either way the outcome is remembered: a firewall that cannot start will not start on the
next request either, and retrying a refused database connection on every request turns a
filtering outage into a latency outage.

Config *loading* is a separate question, and lenient by default — a missing or malformed
`firewall.yml` produces a firewall with no rules that allows everything, and logs at
`error`. Turn that into a startup failure with `global.require_config: true` in your YAML.

## The blocked response

`blocked_response: plain` *(default)* writes the refusal directly, with the headers the
library sends in `block` mode, for the same reason. The banning message is a template over
request data (`{{request.header.X-Foo}}` and friends), so it can carry bytes the client
chose. The library escapes every substitution; the headers are the other belt.

What the body is depends on the library configuration (kanopi/firewall 2.37):

| Library setting | Sent as | Extra header |
|---|---|---|
| none *(default)* | `text/plain; charset=utf-8` | — |
| `global.block_page`, `global.lockdown_page` | `text/html; charset=utf-8`, a complete page | `Content-Security-Policy`, which refuses every script |
| `global.banning_json: true`, to a client whose first `Accept` preference is JSON | `application/json; charset=utf-8` | — |

Every one also carries `X-Content-Type-Options: nosniff` and the library's uncacheable set
(`Cache-Control: private, no-store, …`, `Surrogate-Control`, `CDN-Cache-Control`), and a
lockdown carries `Retry-After`. The bundle sends whatever
`FirewallBlockedException::getContentType()` says, and the policy is the library's
`BlockPage::CONTENT_SECURITY_POLICY`.

```yaml
# config/firewall.yml
global:
  block_page:
    heading: "Access denied"
    message: "Contact support@example.com and quote {{request.id}}."
  lockdown_page: true
  banning_json: true
```

`blocked_response: http_exception` throws an `HttpException` instead, so your error
controller renders the status with your own templates. The banning message is dropped —
an error template is HTML by definition — though the original exception is chained as
`previous`, so it still reaches your logger. **`block_page`, `lockdown_page` and
`banning_json` don't apply in this mode:** your error page is the block page. Their content
type and policy are dropped with the body, so the policy can't refuse your error page's
scripts. The caching headers and `Retry-After` are still sent.

## What a matched rule can do

Seven answers, and the bundle turns each into a response. The first three are the library's
originals; `record`, `redirect` and `mark` arrived in kanopi/firewall 2.26.0, and `tarpit`
in 2.30.0.

| `response:` | Refuses this request | Writes to the block list | The bundle returns |
|---|---|---|---|
| `allow` | — | — | nothing; the request continues |
| `block` | ✅ | ✅ | `getStatusCode()`, the banning message, uncacheable |
| `challenge` | — | — | 200 and the interstitial |
| `record` | — | ✅ | nothing; the **next** request from that client is refused |
| `redirect` | terminal | — | 302–307 to the rule's destination, uncacheable |
| `mark` | — | — | nothing; the request carries a mark for your code |
| `tarpit` | — | — | nothing, a few seconds late; the request then continues |

`record` is what a honeypot needs: refusing the fetch of `/.env` tells a scanner exactly
which URL is wired. `redirect` is a signpost rather than a ban — a notice page, a contact
form — and runs before the block bucket, so the gentlest terminal answer wins. `mark`
turns the firewall into a signal source:

```php
if (in_array('needs-captcha', $request->attributes->get('firewall.marks', []), true)) {
    // Show the CAPTCHA to this visitor, not to everybody.
}
```

All seven show up in the profiler panel with their own verdict, and a redirect names its
destination there — "redirected" without one tells an operator nothing.

### Tarpit

`tarpit` holds the request still, then lets it carry on. It costs a scraper or a slow
credential-stuffing run throughput without refusing anybody:

```yaml
tarpit:
  max_concurrent: 5     # holds at once, across every tarpit rule
  max_seconds: 30       # ceiling on any single hold

plugins:
  - plugin: "Kanopi\\Firewall\\Plugins\\UserAgent"
    response: tarpit
    metadata: { name: slow-the-scrapers, tarpit_seconds: 5 }
    config: ["user_agent@contains:python-requests"]
```

**A hold occupies a PHP worker for its whole duration**, and that worker is exactly what an
attacker can spend on purpose. That's why the cap is there, and what it does when it's full
matters:

- **At capacity, the request is served at once instead of held.** Under attack, the tarpit
  stops tarpitting rather than taking the site down. The panel tells the two apart:
  `tarpitted` for a hold, and `tarpit full` for a request served because the cap was reached.
  The number of holds in flight is shown next to it.
- **The library refuses to start a tarpit rule without a backend that counts holds
  atomically.** `FileStorage` (per host, which is the right scope, since workers are per
  host) and `RedisStorage` can. `InMemoryStorage` can't, so a tarpit rule on it is a
  startup failure. Under `on_startup_failure: fail_open`, that means the whole firewall is
  off, not just the tarpit.
- **In `observe` mode nothing is held.** The rule is logged, and the panel reads
  `tarpitted (observed only)`.
- **It isn't a refusal, so it composes.** A tarpit and a block matching the same client make
  a slow block. The panel shows `blocked` with the hold beside it. A client already on the
  block list is refused without being held.

If a CDN, a load balancer or nginx's `limit_req` sits in front of the site, that's usually a
better place for the delay: none of them spends a PHP worker to do it.

**Lockdown** (`global.lockdown`) refuses everybody but `lockdown_allow`, records nobody,
and answers 503 with `Retry-After` — which the bundle sets on the response, because a CDN
in front of the site otherwise takes a bare 503 for a permanent condition and keeps serving
the refusal after the lockdown is lifted. It is a flag rather than a mode, so nothing that
reports a mode will show it: `bin/console kanopi:firewall:status` reports it on its own
line, and says so loudly when the allowlist is empty.

## The challenge flow

In `exception` mode the library throws instead of rendering, so the bundle owns the HTTP
side of the round trip — but not the document. `ChallengeRequiredException` carries the
provider the firewall resolved and the render context it built, so the interstitial is the
library's own, byte for byte, including the signed `provider_token`.

| The library throws | The bundle returns |
|---|---|
| `ChallengeRequiredException` | 200, `$e->renderInterstitial($request)` |
| `ChallengeSolvedException` | 303 to `getRedirect()`, with the pass cookie |
| `FirewallRedirectException` | 302–307 to `getLocation()` |
| `FirewallBlockedException` | `getStatusCode()`, the banning message |
| `FirewallLockdownException` | the same, plus `Retry-After` |

Every one of them is sent uncacheable, with the library's own `NoStore::HEADERS`:

```
Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0
Pragma: no-cache
Expires: 0
Surrogate-Control: no-store
CDN-Cache-Control: no-store
```

All five, because `no-store` alone isn't enough: Pantheon's Fastly-based Global CDN caches
a response that carries only that. For the challenge page that was a loop. Every visitor
to a challenged URL got the same single-use ALTCHA challenge, the first to solve it got
through, and everyone after was refused and sent back to the same cached page. With
`blocked_response: http_exception`, the headers travel with the `HttpException`, so your
error page carries them too.

303 rather than 302, because the visitor got here by POSTing a solution and a client that
repeats the POST re-submits one a single-use provider has already burned. The pass cookie
expires with the token it carries — the TTL is read off the `ChallengeSolved` event, which
the library announces immediately before it throws — and is set on the path
`ChallengeSolvedException::getCookiePath()` names: `challenge.cookie_path`, or `/` for a
page outside it (kanopi/firewall 2.40).

### The math question

`math`, the provider when none is set, is a low-friction check, not a CAPTCHA. From
kanopi/firewall 2.40 a question is **single use** — a solved one can't be posted again or
handed to other clients — and takes at most **`max_attempts`** answers, right or wrong
(default 3, at most 20). The answer after that is refused without being checked, so a
script can no longer post all 17 possible sums against one question. The page fetches a
new question once its answers run out.

```yaml
kanopi_firewall:
    challenge:
        provider_options:
            max_attempts: 5      # or provider_options: { math: { max_attempts: 5 } }
```

A refused answer comes back as a fresh interstitial, and the `ChallengeFailed` event (and
the profiler panel) says why: `invalid_solution`, `solution_already_used`,
`too_many_attempts` or `unknown_provider`. Each answer and each solve writes a storage
record that lives at most five minutes. With `InMemoryStorage` across several workers the
cap applies per worker, which is one more reason the doctor warns about in-memory storage.

### Per-rule challenge providers

`metadata.challenge_provider` lets a single rule name its own provider — a cheap math
question for a broad heuristic, reCAPTCHA for a login brute-force rule — and it works.

It did not, until kanopi/firewall 2.26.0, and the history is worth one paragraph because
the failure was silent. The bundle used to build the interstitial itself and had no
supported way to sign the `provider_token` that tells the submission handler which provider
to verify against: the prefix was a `private const`, the signer `protected`, the class
`final`. Rendering without it was not a degraded experience but a permanent lockout — the
solution was verified by `challenge.provider`, the pass token carried the wrong name, the
rule rejected it, and the visitor was served the same interstitial forever with nothing
logged above `notice`. This bundle refused to start rather than do that, and reported it as
[kanopi/firewall#311](https://github.com/kanopi/firewall/issues/311).

The library's answer was to put the provider and the signed context on the exception. So
the refusal, the bundle's own renderer and the cache warmer that raised the refusal at
`cache:clear` are all gone, and the whole of consuming the fix is one call.

### Telling the visitor why

The challenge page can carry a notice, so a visitor who's asked again knows why
(kanopi/firewall 2.35). Set a fixed one in `firewall.yml` or inline settings:

```yaml
challenge:
  notice: "We're seeing unusual traffic from your network. Please confirm you're human."
```

Or add one per request from a listener, which gets the same `RequestChallenged` event the
profiler reads, because the bundle hands Symfony's dispatcher to the library:

```php
use Kanopi\Firewall\Event\RequestChallenged;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

#[AsEventListener]
final class ExplainTheChallenge
{
    public function __invoke(RequestChallenged $event): void
    {
        if ($event->getRequest()->cookies->has('signed_out')) {
            $event->addNotice('You were signed out, so we need to check again.');
        }
    }
}
```

The configured notice comes first, then any the listeners add. The library escapes them,
so request data is safe to include.

## Console commands

Sixteen commands under `kanopi:firewall:`, each with a short `kfw:` alias. Nine wrap the
library's shipped scripts; seven answer for themselves, because there is no script behind
them.

Every one of them declares its own options, so `--help` describes the command, a mistyped
option is rejected before it reaches anything, and shell completion works.

### Is it on, and is it working?

| Command | What it answers | Exits non-zero when |
|---|---|---|
| `kanopi:firewall:status` | Is this thing on, what is it enforcing, is any of it failing | The firewall could not be built at all |
| `kanopi:firewall:health` | Is it working **right now** | A configured rule is not running, or a panic file did not take |
| `kanopi:firewall:doctor` | Is it configured **correctly** — the Symfony wiring *and* the library's own checks | Either half reports an error |
| `kanopi:firewall:rules` | What will be evaluated, in evaluation order | — |
| `kanopi:firewall:config` | What the merged configuration actually became | An input failed to load |

An input that loaded with a **warning** is shown too, and doesn't fail anything: a retired
preset such as `logging-pantheon.yml`, which from kanopi/firewall 2.39 loads as nothing and
says what to use instead, or a remote list served from a stale cache. `status` lists them
under `config_load_warnings` beside `config_load_errors`, and `config` names each on
stderr after the document, so stdout stays parseable.

`status` is the one to run first. `health` is the one to point a monitor at: its output is
a fixed, flat shape a check can key off without parsing sentences. `doctor` is the one to
gate a deploy on — it reads prose written for a person, and it is the only one that knows
about the parts of this bundle the library cannot see:

```
Symfony integration checks
--------------------------

 OK  Mode is "enforce"
 OK  Listener priority is 250
        Ahead of the router and the session, so the challenge path is reachable and a
        refused request starts no session.
 WARN  Nothing says whether this is behind a proxy
        framework.trusted_proxies is empty and kanopi_firewall.behind_proxy is "auto", so
        every rule reads getClientIp() unfiltered. Behind a CDN that means every visitor
        arrives as the CDN's address: allowlists match nobody and a per-IP rate limit
        counts the whole internet into one bucket.

 10 ok, 1 warning, 0 error

Library checks (bin/firewall-doctor)
------------------------------------
  ...
```

It checks eleven things, and each one is a way for a perfectly healthy firewall to be doing
nothing: a mode that acts on no verdict, a configuration that declared no rules, an input
that failed to load, a listener priority below the router, a route squatting the challenge
path, an unasserted proxy posture, in-memory storage, `fail_open`, logging that is off,
sub-requests evaluated twice, and scripts that are not where the bundle looks. The
integration half prints a **NOTICE** for something that is fine today but changes in a
later release (kanopi/firewall 2.40); it is counted when there is one and never fails the
command. The integration half runs first on purpose: a firewall whose listener never runs is in perfect
health and completely ineffective, so you should read about the wiring before reading a
clean bill of health about the rules. `--integration-only` needs no readable configuration
at all, which is what makes it usable on the deployment that is broken.

### Who is blocked, and letting them back in

| Command | What it does |
|---|---|
| `kanopi:firewall:block <ip>` | Block one address now, without writing a rule |
| `kanopi:firewall:unblock <ip\|cidr>` | Lift a block, or `--all` to empty the list |
| `kanopi:firewall:blocks` | List, find and inspect what is in force |
| `kanopi:firewall:find-reference <ref>` | Turn the reference off a block page back into a client |

```bash
bin/console kanopi:firewall:block 203.0.113.9 --duration=0 --reason="Scraping /api"
bin/console kanopi:firewall:blocks --list
bin/console kanopi:firewall:find-reference 2CB3B1780E3653DE9C7AFA913F3C1A33
bin/console kanopi:firewall:unblock 203.0.113.0/24 --dry-run
```

`block` and `unblock` have no script behind them: `bin/firewall-block` can list, find, show
and lift, and it cannot *add*. That is deliberate upstream, where a block is something a
rule earns — and it is a gap the first time somebody is on the phone reading a reference
number off an error page. Both are implemented against the library's public API, and both
know two things about the storage contract that are not guessable: `set()`'s expiry is a
duration and not a timestamp, and `set()` on an existing key keeps the *original* expiry.
That second one is why re-blocking is refused rather than silently doing nothing useful —
pass `--force` and it lifts first, so a longer `--duration` applies.

`find-reference` is the answer to the only thing a blocked visitor can read out. The
firewall's page deliberately tells them nothing about which rule matched, so support was
left with a hex string and no way to use it.

Two asymmetries worth knowing, both deliberate: `block` refuses a CIDR range, because a
block is stored under one exact address and a range would sit in the list looking
authoritative while matching no visitor ever (use `kanopi:firewall:rule add --ip=…` for
that). `unblock` accepts one, because lifting matches against what is already stored.

### Withdrawing a challenge pass

A pass token is stateless and signed, so before kanopi/firewall 2.30.0 the only way to stop
one being accepted was to rotate `challenge.secret` — re-challenging every visitor holding a
pass to withdraw one. `kanopi:firewall:challenge` wraps `bin/firewall-challenge`, which keeps
a revocation list in the configured storage instead.

```bash
bin/console kanopi:firewall:challenge --inspect=TOKEN      # address, provider, issued, expires, nonce
bin/console kanopi:firewall:challenge --revoke=TOKEN --reason="Posted in a ticket"
bin/console kanopi:firewall:challenge --revoke-nonce=NONCE # when a log line is what you have
bin/console kanopi:firewall:challenge --status=NONCE
bin/console kanopi:firewall:challenge --restore=NONCE
```

The token is the value of the pass cookie (`fw_challenge_pass`, or whatever
`challenge.cookie_name` says — `STYXKEY_fw_challenge_pass` under the `challenge-pantheon`
preset), or of the challenge header. Give exactly one
action; two are refused rather than run in an order nobody chose, and the refusal comes
before the configuration is written anywhere. The command is handed the *effective*
configuration, because a pass only decodes against the secret that signed it and that secret
usually lives in `kanopi_firewall.challenge.secret`, not in the YAML. A revocation lasts until
the pass would have expired anyway, and is only consulted while `challenge.revocable` is on;
the output says when it is not, and when the storage backend will forget it.

### The rest

| Command | Script | What it answers |
|---|---|---|
| `kanopi:firewall:check` | `firewall-check` | Would *this* request be blocked, and by what? |
| `kanopi:firewall:rule` | `firewall-rule` | Add, remove, enable, disable managed rules |
| `kanopi:firewall:sources` | `firewall-sources` | Fetch and cache remote rule sources |
| `kanopi:firewall:migrate` | `firewall-migrate` | Bring database tables up to the declared schema |
| `kanopi:firewall:log-prune` | `firewall-log-prune` | Delete log rows past their retention |
| `kanopi:firewall:init` | `firewall-init` | Write a starter `firewall.yml` |

```bash
bin/console kanopi:firewall:check --ip=203.0.113.5 --url=/wp-admin/ --explain
bin/console kanopi:firewall:rule init                 # once, before the first add
bin/console kanopi:firewall:rule add --ip=203.0.113.9 --name=office
bin/console kanopi:firewall:rule disable office
bin/console kanopi:firewall:migrate --dry-run         # exits 3 when changes are pending
bin/console kanopi:firewall:doctor -- --help          # the script's own options
```

`check` is safe to point at a production configuration: the script swaps storage for a
throwaway store by default, so asking cannot ban anybody. Pass `--live-storage` when you
mean the durable list.

### Output formats and exit codes

The native commands take `--format=table|json|yaml` — `table` for a person, the other two
for anything else. In a machine format they print the document and nothing else: the
"lift it with…" hints and the warnings about in-memory storage are worth more than they
cost to a person, and are a parse error to everything else.

The wrappers take the scripts' own `--json`, because their output *is* the script's.
`--quiet` is the one rename: Symfony Console owns it, so the scripts' flag is spelled
`--quiet-output`.

Exit codes are the library's, and they are the same across every command here: **0** fine,
notices or warnings only, **1** something configured is not happening or the action was refused,
**2** the configuration could not be read or the arguments made no sense, **3** changes are
pending (`migrate --dry-run` only, so a deploy can gate on it).

`kanopi:firewall:check` is the exception, because its exit code is the verdict: **0**
allowed, **1** blocked, **2** challenged, **3** redirected, **64** the configuration could
not be read or the arguments made no sense, **70** the evaluation failed unexpectedly. A
check with no configuration exits 64 too, rather than the 2 the other commands use, so a
CI gate asserting that a URL is challenged can't pass on an application with no rules.
`--lint` takes no request and exits **1** only on an error. From kanopi/firewall 2.40 it
gives a `notice` for each challenge rule a redirect rule can also match, because a later
release will run redirect rules first; a notice never changes the exit code, and the
`--json` `summary` gains a `notice` count beside `ok`, `warning` and `error`, as
`kanopi:firewall:doctor --json`'s library document does.

`kanopi:firewall:doctor --json` emits *two* documents — the integration findings, then
whatever the script writes. They cannot be merged: the second half comes from another
process, and buffering it to splice the two would mean a doctor that appears to hang while
it waits on a slow database. For one machine-readable answer use `--integration-only
--json`, or `kanopi:firewall:health --format=json`.

### Why subprocesses, and what they are given

The wrapped scripts are subprocesses rather than native rewrites on purpose. They are 150
to 640 lines each of argument parsing, output formatting and exit-code policy — and most of
it is not reachable through a public class. Rewriting them would buy nicer output and cost a
2,500-line fork that drifts from the parent on every release, in the one part of the system
you reach for during an incident. A passthrough after `--` survives as an escape hatch, so
an option added upstream is usable before this bundle is updated for it.

They see the configuration the listener actually runs, not just `config_files`. Inline
`settings` and everything the bundle decides — the forced mode, the proxy posture, the
challenge path and cookie, a `challenge.secret` set in bundle config — are written to
short-lived 0600 files alongside the real ones and deleted afterwards.

That is a fix, not a flourish. Passing only `config_files` meant putting the secret where
this README tells you to put it and then reading:

```
✗ The firewall refuses to start with this configuration
    response: challenge plugins are configured but `challenge.secret` is empty.
```

— about an application that starts and serves challenges perfectly well. A health command
that invents a fatal error is worse than none, because the next real one gets ignored too.

Two exceptions. `kanopi:firewall:rule` sees only the real files: it *edits* configuration,
placing a managed file beside the first config it is given, so a generated one would put
that file in the temp directory and offer rules for editing that nothing can edit. And an
explicit `--config=` is taken at face value — you are asking about that file, not about
this application.

The remaining consequence is that there is no interactive TTY: `kanopi:firewall:init` takes
its four answers as options and falls back to their defaults rather than prompting.

### In a deploy

```bash
bin/console kanopi:firewall:migrate      # additive only; never drops or renames
bin/console kanopi:firewall:sources      # warm the caches before traffic arrives
bin/console kanopi:firewall:doctor       # fails the deploy if something is not running
```

And for a monitor, every thirty minutes:

```bash
bin/console kanopi:firewall:health --format=json
```

## Logging

The library logs through PSR-3, and those lines are the audit trail — "who was blocked, by
which rule, when" exists nowhere else. `logging.mode` decides whose handlers win:

- `replace` *(default)* — the library logs to your Monolog channel, so it lands wherever
  `monolog.yaml` says and shows up in the profiler's log panel. Its own `logger:` block
  stops taking effect.
- `merge` — keep the library's logger *and* add your handlers to it. Use this when the
  `logger:` block configures something you want to keep, such as a `DatabaseHandler` held
  as a retained audit trail.
- `off` — leave the library alone. Forced automatically when MonologBundle is not
  installed.

**Challenges log at `warning`** from kanopi/firewall 2.39, as blocks do; they logged at
`notice`. Every served interstitial now reaches handlers at `warning`, including alerting
ones (Slack, Sentry, email) and the routing example below, so check their levels before
upgrading. Every verdict also carries an `outcome` (`blocked`, `challenged`, `redirected`,
`would_block`…) in its context.

In `merge` (or `off`) mode with the library's `DatabaseHandler`, run `bin/console
kanopi:firewall:migrate` after upgrading to 2.39 to add the `outcome` column and its index.
Until then each logged verdict pays one failed insert and a warning, and the outcome is
written into `context`. On a large table, run `kanopi:firewall:log-prune` first and migrate
off-peak. To keep a database log on Pantheon, use `DatabaseHandler` at `Warning` with
`storage-pantheon.yml`'s connection, not the retired `logging-pantheon.yml`.

The channel (`kanopi_firewall` by default) is declared for you via `monolog.channels`, so
routing it somewhere of its own just works:

```yaml
monolog:
    handlers:
        firewall:
            type: rotating_file
            path: '%kernel.logs_dir%/firewall.log'
            level: info
            channels: ['kanopi_firewall']
```

## Profiler panel

On by default in debug. It shows the verdict, the rule that produced it, the mode actually
in force versus the one configured, and whether a panic file is overriding it. A
configuration that loaded with warnings — a retired preset, a stale remote list — turns the
toolbar yellow and lists them.

It also shows the two health lists, which are the reason it is worth having:

- **Rules that failed to build** — `getFailedRules()`. These are **not running**. A rate
  limit whose Redis constructor threw is skipped, logged once at `error`, and otherwise
  indistinguishable from a rule that matched nothing.
- **Backends running blind** — `getDegradedBackends()`. These *are* running and have
  nothing to consult. `RedisStorage` catches a connection failure and answers every read as
  though the store were empty, so the rule constructs fine and allows everyone.

Both build every rule that is not built yet, which is what opens a storage connection, so
the panel skips them on any request the firewall did not evaluate. Set
`profiler.collect_health: false` to skip them entirely.

For a production health endpoint, autowire `Kanopi\FirewallBundle\Firewall\FirewallFactory`
and call the same two methods — off a request path, as the library's docs say.

## Decision events

The container's `event_dispatcher` is handed to `Firewall::create()` directly; Symfony's
dispatcher is a PSR-14 dispatcher, so there is no adapter. Listen the ordinary way:

```php
use Kanopi\Firewall\Event\RequestBlocked;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

#[AsEventListener]
final class NotifyOnBlock
{
    public function __invoke(RequestBlocked $event): void
    {
        if (!$event->isEnforced()) {
            return; // observe mode — recorded, not applied
        }

        // $event->getPlugin(), ->getStatusCode(), ->wasAlreadyBlocked()
    }
}
```

They are read-only by design. A listener cannot change a verdict, and one that throws is
swallowed and logged by the library — so do not build anything that depends on one running.
The bundle obeys its own advice: it registers a listener to remember which rule matched
(for the profiler) and how long a challenge should last (for the pass cookie), and both
degrade to a sensible default when nothing was recorded.

## Requirements

PHP 8.1–8.5 and `kanopi/firewall ^2.40`. 2.26 is what brings the response actions above and the challenge fix below; 2.30 adds the tarpit, whose decisions the profiler panel reports; 2.33 is where a block list can say its answers are incomplete, which the native block commands pass on, and where the firewall's own YAML can name trusted proxies, which `kanopi:firewall:doctor` recognises; 2.34.1 publishes the cache headers every response above is sent with, while 2.35 makes sure every install has the off-site redirect fix and the normalised paths; 2.37 is where a block can be an HTML page or JSON and says which, so the bundle can send it as what it is; 2.39 stops the math challenge sending its answer to the client, closes a concurrent ALTCHA replay, and ships the `challenge-pantheon` preset; and 2.40 is where the pass cookie can be scoped with `challenge.cookie_path`, a math question becomes single use with an answer cap, and a diagnosis can be a `notice`. Reverse-DNS providers (2.38) need PHP's `curl` extension; nothing else does:

| Symfony | Supported | Tested in CI | Notes |
|---|---|---|---|
| 6.4 LTS | yes | PHP 8.1–8.5, plus a 6.4.0 floor | |
| 7.3 | yes | not directly | Same constraint branch as 7.4; add `7.3.*` to the matrix if you need it asserted |
| 7.4 LTS | yes | PHP 8.2–8.5 | |
| **8.0** | **no** | — | `kanopi/firewall` requires `~8.1`, which skips the 8.0 line. No resolution exists; supporting it needs an upstream change first. |
| 8.1 | yes | PHP 8.4–8.5, plus an 8.1.0 floor | Symfony 8.1 requires PHP 8.4.1 |

Every combination above is a separate CI job, and each one asserts that **every**
`symfony/*` package resolved to the line it claims before it runs anything.

Each supported line also gets a `--prefer-lowest` job, because `~6.4` and `~8.1` promise
that **6.4.0 and 8.1.0** work and every other job resolves the newest patch. The 8.1 floor
earned its place the moment it was added: at Symfony 8.1.0 a deprecation from a floor
dependency printed into a fixture server's response body and broke a test that passes on
8.1.6.

That assertion is not ceremony. With a PHP-only matrix, Composer settled on a *mixed* set
on every PHP version — `http-kernel` and `framework-bundle` at 7.4 while `console`,
`http-foundation` and `process` sat at 8.1. No application runs that combination, the
8.x line was never actually exercised, and it hid a real break:
`Console\Application::add()` was removed in Symfony 8.

To run any of those jobs locally, in the image CI uses:

```bash
composer test:matrix                                   # every cell, ~15 minutes
composer test:matrix -- --php=8.1 --symfony=6.4.*      # one cell
composer test:matrix -- --php=8.1 --symfony=6.4.* --deps=lowest
composer test:matrix -- --php=8.5 --symfony=8.1.* --coverage
```

That is `bin/test-matrix`, and it needs Docker and nothing else — the point being that a
machine has one PHP version and the matrix is five wide, so the failures that only appear
on 8.1 or 8.5 are invisible until something else runs them. It mounts the checkout
read-only and builds inside the container, so a matrix run cannot leave your own `vendor/`
resolved onto Symfony 6.4. Coverage is off unless you ask, because reaching the gate means
compiling Xdebug from PECL in each container and line coverage does not vary by PHP
version in any way these tests can express.

Without Docker, the same job by hand:

```bash
composer global require symfony/flex
SYMFONY_REQUIRE=6.4.* composer update -W
composer test
```

Note what that does to the checkout: it resolves `vendor/` onto 6.4 until you update back.

Install Flex **globally**, not into this package. As a dev dependency it writes a Symfony
application skeleton (`config/`, `public/`, `bin/console`, `.env`) into the checkout —
`--no-scripts` does not stop it, and one of its recipes appends `/phpunit.xml` to
`.gitignore`, which would quietly stop this package's own PHPUnit config from being
committed. It would also fall under `--prefer-lowest` and resolve to a version that
fatals on a current Composer. Globally it is tooling: outside the dependency graph, and
it applies no recipes.

## Development

```bash
composer install
composer test           # both suites, no coverage
composer test:gate      # coverage, then the 100% line/method gate
composer check          # PHPCS + PHPStan at max
```

The suite runs a real kernel, because the interesting failures are wiring failures: a
listener priority that lets the router claim the challenge path, an extension that stops
declaring its Monolog channel, a service argument that no longer resolves. One test starts
`php -S` in a subprocess — `observe` mode cannot be proven from PHPUnit, which runs on the
`cli` SAPI where the library short-circuits before evaluating anything.

It is still a test suite, so it is worth installing the bundle into a scratch Symfony
application before a release and driving it by hand. Two defects in this package were
found that way and by nothing else: the `doctor` false positive above, and a proxy bridge
that read `kernel.trusted_proxies` at container-build time — where FrameworkBundle's own
default for it is the unresolvable string `%env(default::SYMFONY_TRUSTED_PROXIES)%`, so
every application that had never configured a proxy would have been told it had one.

## License

MIT. See [LICENSE](LICENSE).
