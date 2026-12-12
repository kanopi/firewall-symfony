<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-symfony package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\FirewallBundle\Tests\Unit\Http;

use Kanopi\Firewall\Event\ChallengeSolved;
use Kanopi\Firewall\Event\RequestAllowed;
use Kanopi\Firewall\Exception\ChallengeRequiredException;
use Kanopi\Firewall\Exception\ChallengeSolvedException;
use Kanopi\Firewall\Exception\FirewallBlockedException;
use Kanopi\Firewall\Exception\FirewallLockdownException;
use Kanopi\Firewall\Exception\FirewallRedirectException;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Page\BlockPage;
use Kanopi\Firewall\Utility\NoStore;
use Kanopi\FirewallBundle\EventListener\DecisionRecorder;
use Kanopi\FirewallBundle\Http\ChallengeConfigResolver;
use Kanopi\FirewallBundle\Http\FirewallResponseFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

#[CoversClass(FirewallResponseFactory::class)]
final class FirewallResponseFactoryTest extends TestCase
{
    /**
     * Fixture configuration directory.
     */
    private const CONFIG = __DIR__ . '/../../Fixtures/config/';

    /**
     * The cookie attributes the bundle defaults to, mirroring the library.
     */
    private const COOKIE = [
        'path' => null,
        'domain' => null,
        'secure' => true,
        'http_only' => true,
        'same_site' => 'strict',
    ];

    public function testABlockCarriesItsStatusAndMessage(): void
    {
        $response = $this->factory()->blocked(new FirewallBlockedException('Blocked: 203.0.113.5', 403));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('Blocked: 203.0.113.5', $response->getContent());
    }

    public function testABlockIsServedAsUnsniffablePlainText(): void
    {
        // The banning message is a template over request data — headers,
        // query, cookies — so escaping is one belt and a content type no
        // browser will parse as markup is the other.
        $response = $this->factory()->blocked(new FirewallBlockedException('x', 429));

        self::assertSame('text/plain; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertUncacheable($response);
    }

    public function testPlainTextCarriesNoContentSecurityPolicy(): void
    {
        // The policy describes a document. Text is never parsed as one.
        $response = $this->factory()->blocked(new FirewallBlockedException('x', 403));

        self::assertFalse($response->headers->has('Content-Security-Policy'));
    }

    public function testABlockPageIsServedAsHtmlThatCannotRunScript(): void
    {
        // `global.block_page` (kanopi/firewall 2.37) makes the message a
        // whole document. Sent as text/plain it showed as source; sent as
        // HTML it needs the library's policy, which refuses every script.
        $page = '<!DOCTYPE html><html><body><p>Blocked</p></body></html>';
        $response = $this->factory()->blocked(
            new FirewallBlockedException($page, 403, null, 'text/html; charset=utf-8')
        );

        self::assertSame($page, $response->getContent());
        self::assertSame('text/html; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame(BlockPage::CONTENT_SECURITY_POLICY, $response->headers->get('Content-Security-Policy'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertUncacheable($response);
    }

    public function testAJsonRefusalIsServedAsJson(): void
    {
        // `global.banning_json` answers an API client in its own format.
        $body = '{"error":"blocked","status":403,"request_id":"abc"}';
        $response = $this->factory()->blocked(
            new FirewallBlockedException($body, 403, null, 'application/json; charset=utf-8')
        );

        self::assertSame($body, $response->getContent());
        self::assertSame('application/json; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertFalse($response->headers->has('Content-Security-Policy'));
        self::assertUncacheable($response);
    }

    public function testALockdownPageKeepsItsRetryAfterAndItsPolicy(): void
    {
        $response = $this->factory()->blocked(
            new FirewallLockdownException('<!DOCTYPE html><p>Back soon</p>', 503, 600, null, 'text/html; charset=utf-8')
        );

        self::assertSame('text/html; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame(BlockPage::CONTENT_SECURITY_POLICY, $response->headers->get('Content-Security-Policy'));
        self::assertSame('600', $response->headers->get('Retry-After'));
    }

    public function testHttpExceptionModeDropsTheBlockPageAndItsPolicy(): void
    {
        // The application's error page renders the refusal in this mode, so
        // `block_page` does not apply. Its type and policy describe a body
        // that is not sent, and the policy would refuse the scripts on the
        // application's own error page.
        try {
            $this->factory(blockedResponse: 'http_exception')->blocked(
                new FirewallBlockedException('<!DOCTYPE html><p>Blocked</p>', 403, null, 'text/html; charset=utf-8')
            );
            self::fail('an HttpException should have been thrown');
        } catch (HttpException $httpException) {
            self::assertSame('', $httpException->getMessage());
            self::assertSame(NoStore::HEADERS, $httpException->getHeaders());
        }
    }

    #[DataProvider('provideImpossibleStatusCodes')]
    public function testAnOutOfRangeStatusFallsBackToBadRequest(int $configured): void
    {
        // `getStatusCode()` is the exception's code, and that is whatever an
        // operator typed into `banning_status_code`. Handing 0 or 999 to
        // Response would throw from inside the listener and turn a block
        // into a stack trace.
        self::assertSame(400, $this->factory()->blocked(new FirewallBlockedException('x', $configured))->getStatusCode());
    }

    /**
     * @return iterable<string, array{0: int}>
     */
    public static function provideImpossibleStatusCodes(): iterable
    {
        yield 'zero' => [0];
        yield 'below the range' => [99];
        yield 'above the range' => [600];
        yield 'negative' => [-1];
    }

    public function testHttpExceptionModeThrowsForTheErrorController(): void
    {
        try {
            $this->factory(blockedResponse: 'http_exception')
                ->blocked(new FirewallBlockedException('Blocked: 203.0.113.5', 403));
            self::fail('an HttpException should have been thrown');
        } catch (HttpException $httpException) {
            self::assertSame(403, $httpException->getStatusCode());
            // The message is dropped: an error template is HTML, and the
            // banning message can carry bytes the client chose.
            self::assertSame('', $httpException->getMessage());
            self::assertInstanceOf(FirewallBlockedException::class, $httpException->getPrevious());
            // The error controller writes the body, but a host's error page
            // cached at the edge is the same block outliving the ban.
            self::assertSame(NoStore::HEADERS, $httpException->getHeaders());
        }
    }

    public function testTheInterstitialIsServedAsAnUncacheableTwoHundred(): void
    {
        $request = Request::create('/gated');
        $response = $this->factory()->challengeRequired($this->challenge($request), $request);

        // 200 because the visitor is being asked a question, not refused —
        // a 4xx would have a CDN and a browser treat a solvable page as an
        // error.
        self::assertSame(200, $response->getStatusCode());
        self::assertSame('text/html; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertUncacheable($response);
        self::assertStringContainsString('challenge_answer', (string) $response->getContent());
    }

    public function testARuleWithItsOwnProviderRendersWithASignedProviderToken(): void
    {
        // The lockout this package reported as kanopi/firewall#311, now the
        // other way round. The default provider is `math` and the rule names
        // `altcha`, so the interstitial has to say which one served it — and
        // that field is signed by the library, which is the only thing that
        // can sign it.
        $request = Request::create('/gated');

        $content = (string) $this->factory()
            ->challengeRequired($this->challenge($request, 'per-rule-provider.yml'), $request)
            ->getContent();

        // The field is named for the interface constant and carries the
        // signed value; `provider_token` is the context key, not the markup.
        self::assertStringContainsString('name="challenge_provider"', $content);
        self::assertStringContainsString('altcha', $content, 'the rule\'s provider served it, not the default');
    }

    public function testARedirectedVisitorIsSentOnUncacheably(): void
    {
        // `response: redirect` is a signpost and not a ban, and a cached
        // copy would send the next visitor to the same notice.
        $response = $this->factory()->redirected(new FirewallRedirectException('/notice', 302));

        self::assertSame(302, $response->getStatusCode());
        self::assertSame('/notice', $response->headers->get('Location'));
        self::assertUncacheable($response);
    }

    public function testARedirectStatusThatIsNotARedirectFallsBackToOne(): void
    {
        // `RedirectResponse` refuses anything outside 300-399 outright, so
        // the block path's fallback of 400 would throw from inside the
        // listener — the visitor refused with a stack trace instead of sent
        // where the rule meant to send them.
        $response = $this->factory()->redirected(new FirewallRedirectException('/notice', 999));

        self::assertSame(302, $response->getStatusCode());
        self::assertSame('/notice', $response->headers->get('Location'));
    }

    public function testALockdownCarriesRetryAfterForTheCdnInFront(): void
    {
        // Without it a CDN takes a bare 503 for a permanent condition and
        // keeps serving the refusal after the lockdown is lifted.
        $response = $this->factory()->blocked(new FirewallLockdownException('Down for maintenance', 503, 600));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('600', $response->headers->get('Retry-After'));
    }

    public function testAnOrdinaryBlockCarriesNoRetryAfter(): void
    {
        $response = $this->factory()->blocked(new FirewallBlockedException('Blocked', 403));

        self::assertFalse($response->headers->has('Retry-After'));
    }

    public function testLockdownKeepsItsRetryAfterThroughTheErrorController(): void
    {
        // The body belongs to the application's error template in this mode;
        // the headers are still the firewall's to state.
        try {
            $this->factory(blockedResponse: 'http_exception')
                ->blocked(new FirewallLockdownException('Down for maintenance', 503, 600));
            self::fail('http_exception mode should throw');
        } catch (HttpException $httpException) {
            self::assertSame(503, $httpException->getStatusCode());
            self::assertSame(NoStore::HEADERS + ['Retry-After' => '600'], $httpException->getHeaders());
        }
    }

    public function testASolvedChallengeRedirectsWithThePassCookie(): void
    {
        $response = $this->factory()->challengeSolved(new ChallengeSolvedException('token-value', '/wanted'));

        // 303, not 302: the visitor got here by POSTing a solution, and a
        // client that repeats the POST re-submits one a single-use provider
        // has already burned.
        self::assertSame(Response::HTTP_SEE_OTHER, $response->getStatusCode());
        self::assertSame('/wanted', $response->headers->get('Location'));
        self::assertUncacheable($response, 'it carries a pass token');

        $cookie = $response->headers->getCookies()[0];
        self::assertSame('fw_challenge_pass', $cookie->getName());
        self::assertSame('token-value', $cookie->getValue());
        self::assertTrue($cookie->isSecure());
        self::assertTrue($cookie->isHttpOnly());
        self::assertSame('strict', $cookie->getSameSite());
    }

    public function testAJsonSubmissionGetsTheTokenAndRedirectAsJson(): void
    {
        $request = Request::create('/_firewall/challenge', 'POST');
        $request->headers->set('Accept', 'application/json');

        $response = $this->factory()->challengeSolved(new ChallengeSolvedException('token-value', '/wanted'), $request);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertStringStartsWith('application/json', (string) $response->headers->get('Content-Type'));
        self::assertSame(
            ['token' => 'token-value', 'redirect' => '/wanted'],
            json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR)
        );
        self::assertFalse($response->headers->has('Location'));
        self::assertUncacheable($response, 'it carries a pass token in its body');
        self::assertSame('token-value', $response->headers->getCookies()[0]->getValue());
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function provideAcceptHeaders(): iterable
    {
        yield 'json' => ['application/json', true];
        yield 'a +json type' => ['application/vnd.api+json', true];
        yield 'json first' => ['application/json, text/html;q=0.9', true];
        yield 'a browser navigating' => ['text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', false];
        yield 'json after html' => ['text/html, application/json;q=0.5', false];
        yield 'anything' => ['*/*', false];
    }

    #[DataProvider('provideAcceptHeaders')]
    public function testOnlyAFirstPreferenceForJsonGetsJson(string $accept, bool $json): void
    {
        $request = Request::create('/_firewall/challenge', 'POST');
        $request->headers->set('Accept', $accept);

        $response = $this->factory()->challengeSolved(new ChallengeSolvedException('t', '/wanted'), $request);

        self::assertSame($json ? Response::HTTP_OK : Response::HTTP_SEE_OTHER, $response->getStatusCode());
    }

    public function testTheCookieExpiresWithTheTokenItCarries(): void
    {
        $recorder = new DecisionRecorder();
        $recorder->record(new ChallengeSolved(Request::create('/'), 'math', 120));

        $response = $this->factory($recorder)->challengeSolved(new ChallengeSolvedException('t', '/'));

        self::assertEqualsWithDelta(time() + 120, $response->headers->getCookies()[0]->getExpiresTime(), 5.0);
    }

    public function testTheCookieFallsBackToAnHourWithoutARecordedSolve(): void
    {
        $response = $this->factory()->challengeSolved(new ChallengeSolvedException('t', '/'));

        self::assertEqualsWithDelta(time() + 3600, $response->headers->getCookies()[0]->getExpiresTime(), 5.0);
    }

    public function testAnUnrelatedDecisionAlsoFallsBackToAnHour(): void
    {
        $recorder = new DecisionRecorder();
        $recorder->record(new RequestAllowed(Request::create('/')));

        $response = $this->factory($recorder)->challengeSolved(new ChallengeSolvedException('t', '/'));

        self::assertEqualsWithDelta(time() + 3600, $response->headers->getCookies()[0]->getExpiresTime(), 5.0);
    }

    public function testANonPositiveTtlFallsBackToAnHour(): void
    {
        $recorder = new DecisionRecorder();
        $recorder->record(new ChallengeSolved(Request::create('/'), 'math', 0));

        $response = $this->factory($recorder)->challengeSolved(new ChallengeSolvedException('t', '/'));

        self::assertEqualsWithDelta(time() + 3600, $response->headers->getCookies()[0]->getExpiresTime(), 5.0);
    }

    public function testAnEmptyCookieNameSkipsCookieDelivery(): void
    {
        // How an API-only deployment turns the cookie off: the token comes
        // back to the client another way and returns as the header.
        $factory = $this->factory(cookieName: '');

        self::assertSame([], $factory->challengeSolved(new ChallengeSolvedException('t', '/'))->headers->getCookies());
    }

    public function testTheCookieAttributesAreConfigurable(): void
    {
        $factory = $this->factory(cookieOptions: [
            'path' => null,
            'domain' => 'example.test',
            'secure' => false,
            'http_only' => false,
            'same_site' => 'lax',
        ]);

        $cookie = $factory->challengeSolved(new ChallengeSolvedException('t', '/'))->headers->getCookies()[0];

        self::assertSame('example.test', $cookie->getDomain());
        self::assertFalse($cookie->isSecure());
        self::assertFalse($cookie->isHttpOnly());
        self::assertSame('lax', $cookie->getSameSite());
    }

    public function testTheCookieIsScopedToThePathTheLibraryChose(): void
    {
        // kanopi/firewall 2.40: `challenge.cookie_path`, or `/` when the page
        // being returned to is outside it. The library decides and says so.
        $cookie = $this->factory()
            ->challengeSolved(new ChallengeSolvedException('t', '/search/results', null, '/search'))
            ->headers->getCookies()[0];

        self::assertSame('/search', $cookie->getPath());
    }

    public function testTheDeprecatedBundlePathCannotUndoTheLibrarysFallback(): void
    {
        // `cookie.path` used to scope the cookie here, with no fallback, so a
        // visitor challenged outside it never got a pass that came back. It
        // is forwarded to the library as `cookie_path` now; what the
        // exception says is final.
        $factory = $this->factory(cookieOptions: ['path' => '/search'] + self::COOKIE);

        $cookie = $factory->challengeSolved(new ChallengeSolvedException('t', '/account', null, '/'))->headers->getCookies()[0];

        self::assertSame('/', $cookie->getPath());
    }

    /**
     * A real `ChallengeRequiredException`, from a real firewall.
     *
     * Not constructed by hand. The whole value of the 2.26.0 fix is that the
     * exception carries the provider the firewall resolved and the context it
     * built — including the `provider_token` this package could not sign —
     * so an exception assembled here would be testing the assembly rather
     * than the thing that was fixed.
     *
     * @param Request $request
     *   The request to have challenged.
     * @param string $fixture
     *   The configuration to challenge it with.
     */
    private function challenge(Request $request, string $fixture = 'challenge.yml'): ChallengeRequiredException
    {
        try {
            Firewall::create([self::CONFIG . $fixture], ['[global][mode]' => 'exception'])->evaluate($request);
        } catch (ChallengeRequiredException $challengeRequiredException) {
            return $challengeRequiredException;
        }

        self::fail(sprintf('%s should have challenged %s', $fixture, $request->getPathInfo()));
    }

    /**
     * A factory over the challenge fixture.
     *
     * @param array{path: string|null, domain: string|null, secure: bool, http_only: bool, same_site: 'lax'|'strict'|'none'}|null $cookieOptions
     *   Cookie attributes, defaulting to the bundle's.
     */
    private function factory(
        ?DecisionRecorder $recorder = null,
        string $blockedResponse = 'plain',
        ?string $cookieName = null,
        ?array $cookieOptions = null
    ): FirewallResponseFactory {
        $recorder ??= new DecisionRecorder();
        $overrides = $cookieName === null ? [] : ['[challenge][cookie_name]' => $cookieName];
        $resolver = new ChallengeConfigResolver([self::CONFIG . 'challenge.yml'], $overrides);

        return new FirewallResponseFactory(
            $resolver,
            $recorder,
            $cookieOptions ?? self::COOKIE,
            $blockedResponse
        );
    }

    /**
     * Every header in the library's set, so no cache between the firewall
     * and the visitor stores the response (kanopi/firewall 2.34.1).
     *
     * Directive by directive, because Symfony reorders `Cache-Control`.
     */
    private static function assertUncacheable(Response $response, string $why = ''): void
    {
        $cacheControl = (string) $response->headers->get('Cache-Control');

        foreach (explode(', ', NoStore::HEADERS['Cache-Control']) as $directive) {
            self::assertStringContainsString($directive, $cacheControl, $why);
        }

        foreach (['Pragma', 'Expires', 'Surrogate-Control', 'CDN-Cache-Control'] as $name) {
            self::assertSame(NoStore::HEADERS[$name], $response->headers->get($name), $name . ($why === '' ? '' : ': ' . $why));
        }
    }
}
