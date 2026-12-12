<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-symfony package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\FirewallBundle\Tests\Integration;

use Kanopi\Firewall\Event\ChallengeFailed;
use Kanopi\Firewall\Logging\LoggingFactory;
use Kanopi\Firewall\Page\BlockPage;
use Kanopi\FirewallBundle\EventListener\DecisionRecorder;
use Kanopi\FirewallBundle\Tests\Fixtures\MathChallengeSolver;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Kanopi\FirewallBundle\Tests\Fixtures\TestKernel;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * The bundle in a real kernel, handling real requests.
 *
 * These are the tests that would catch a regression a unit test cannot see:
 * a listener priority that lets the router claim the challenge path, a
 * compiler pass that stopped running, a service argument that no longer
 * resolves.
 */
#[CoversNothing]
final class KernelIntegrationTest extends TestCase
{
    /**
     * Fixture configuration directory.
     */
    private const CONFIG = __DIR__ . '/../Fixtures/config/';

    /**
     * {@inheritdoc}
     */
    protected function tearDown(): void
    {
        (new Filesystem())->remove(sys_get_temp_dir() . '/kanopi-firewall-bundle-tests');

        // Static on the library, and the logging test replaces it. Left in
        // place it would route a later test's firewall through a handler
        // belonging to a kernel that no longer exists.
        LoggingFactory::setLogger(new \Monolog\Logger('firewall'));
    }

    public function testABlockedRequestNeverReachesTheApplication(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('Blocked: 203.0.113.5', $response->getContent());
        self::assertStringNotContainsString('application reached', (string) $response->getContent());
    }

    public function testABlockedResponseIsPlainTextAndUnsniffable(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'));

        // The banning message is a template over request data, so the two
        // headers that stop it rendering as markup are part of the contract.
        self::assertSame('text/plain; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        // The whole set, through the kernel, so no response listener strips
        // what the factory set (kanopi/firewall 2.34.1).
        self::assertStringContainsString('no-cache', (string) $response->headers->get('Cache-Control'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-store', $response->headers->get('Surrogate-Control'));
        self::assertSame('no-store', $response->headers->get('CDN-Cache-Control'));
    }

    public function testABlockPageIsServedAsHtmlWithTheLibrarysPolicy(): void
    {
        // kanopi/firewall 2.37's `global.block_page`, end to end: the
        // library builds the document in `exception` mode and the bundle
        // has to send it as what it is.
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'block.yml'],
            'settings' => ['global' => ['block_page' => ['heading' => 'Not this time']]],
        ]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'));

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('text/html; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertSame(BlockPage::CONTENT_SECURITY_POLICY, $response->headers->get('Content-Security-Policy'));
        self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        self::assertSame('no-store', $response->headers->get('CDN-Cache-Control'));
        self::assertStringContainsString('<html', (string) $response->getContent());
        self::assertStringContainsString('Not this time', (string) $response->getContent());
    }

    public function testAnApiClientIsRefusedInJsonWhenAskedFor(): void
    {
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'block.yml'],
            'settings' => ['global' => ['banning_json' => true]],
        ]);

        $request = $this->request('/', '203.0.113.5');
        $request->headers->set('Accept', 'application/json');
        $response = $kernel->handle($request);

        self::assertSame('application/json; charset=utf-8', $response->headers->get('Content-Type'));
        self::assertFalse($response->headers->has('Content-Security-Policy'));
        $body = json_decode((string) $response->getContent(), true);
        self::assertIsArray($body);
        self::assertSame('blocked', $body['error'] ?? null);
    }

    public function testAnUnmatchedRequestReachesTheApplication(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']]);

        $response = $kernel->handle($this->request('/', '198.51.100.1'));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application reached', $response->getContent());
    }

    public function testTheChallengePathIsReachedBeforeTheRouterCanClaimIt(): void
    {
        // `/gated` is a real route in the test kernel, so a listener running
        // after RouterListener would never see this request as a challenge —
        // it would be dispatched to the controller instead.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']]);

        $response = $kernel->handle($this->request('/gated', '198.51.100.1'));

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('/_firewall/challenge', (string) $response->getContent());
        self::assertStringNotContainsString('application reached', (string) $response->getContent());
        // Symfony's ResponseHeaderBag normalises `no-store` by adding
        // `private`; what matters is that nothing caches the interstitial.
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        // `no-store` alone is what Pantheon's CDN cached, handing every
        // visitor the same single-use challenge.
        self::assertSame('no-store', $response->headers->get('CDN-Cache-Control'));
        self::assertSame('no-store', $response->headers->get('Surrogate-Control'));
    }

    public function testAnEmptySecretInTheEnvironmentLeavesTheYamlSecretAlone(): void
    {
        // A committed .env leaves FIREWALL_CHALLENGE_SECRET empty, as Symfony
        // leaves APP_SECRET. At compile time the bundle sees a placeholder and
        // writes the override; at runtime it resolved to '' and replaced the
        // secret firewall.yml carries, so every challenge rule failed to start.
        $previous = $_SERVER['FIREWALL_CHALLENGE_SECRET'] ?? null;
        $_SERVER['FIREWALL_CHALLENGE_SECRET'] = '';

        try {
            $kernel = $this->boot([
                'config_files' => [self::CONFIG . 'challenge.yml'],
                'challenge' => ['secret' => '%env(FIREWALL_CHALLENGE_SECRET)%'],
            ]);

            $response = $kernel->handle($this->request('/gated', '198.51.100.1'));
        } finally {
            if ($previous === null) {
                unset($_SERVER['FIREWALL_CHALLENGE_SECRET']);
            } else {
                $_SERVER['FIREWALL_CHALLENGE_SECRET'] = $previous;
            }
        }

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('/_firewall/challenge', (string) $response->getContent(), 'the interstitial, not an error page');
    }

    public function testChallengeNoticesFromConfigAndFromAListenerReachTheInterstitial(): void
    {
        // kanopi/firewall 2.35. Both routes ride in the render context the
        // ChallengeRequiredException carries, and the listener reaches the
        // event because the bundle hands Symfony's dispatcher to the library.
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'challenge.yml'],
            'settings' => ['challenge' => ['notice' => 'We are seeing unusual traffic from your network.']],
        ]);
        $kernel->boot();

        /** @var \Symfony\Component\EventDispatcher\EventDispatcherInterface $dispatcher */
        $dispatcher = $this->service($kernel, 'event_dispatcher');
        $dispatcher->addListener(
            \Kanopi\Firewall\Event\RequestChallenged::class,
            static function (\Kanopi\Firewall\Event\RequestChallenged $event): void {
                $event->addNotice('Your session was signed out <for safety>.');
            }
        );

        $html = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();

        self::assertStringContainsString('We are seeing unusual traffic from your network.', $html);
        self::assertStringContainsString('Your session was signed out &lt;for safety&gt;.', $html, 'escaped by the renderer');
    }

    public function testASolvedChallengeSetsThePassCookieAndRedirects(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']]);

        // Render the interstitial first: the math provider signs the answer
        // into the page, so the solution has to come from a real challenge.
        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $solution = MathChallengeSolver::solve($interstitial);

        $submission = Request::create('/_firewall/challenge', 'POST', $solution);
        $submission->server->set('REMOTE_ADDR', '198.51.100.1');

        $response = $kernel->handle($submission);

        self::assertSame(Response::HTTP_SEE_OTHER, $response->getStatusCode());
        self::assertSame('/gated', $response->headers->get('Location'));

        $cookies = $response->headers->getCookies();
        self::assertCount(1, $cookies);
        self::assertSame('fw_challenge_pass', $cookies[0]->getName());
        self::assertTrue($cookies[0]->isHttpOnly());
        self::assertTrue($cookies[0]->isSecure());
        self::assertSame('strict', $cookies[0]->getSameSite());
        // The rule declares default_expiration_time: 120, and the library
        // carries that onto the token — so the cookie has to agree.
        self::assertEqualsWithDelta(time() + 120, $cookies[0]->getExpiresTime(), 5.0);
    }

    public function testThePantheonPresetsCookieNameSurvivesTheBundle(): void
    {
        // kanopi/firewall 2.39's `challenge-pantheon` preset names the pass
        // cookie `STYXKEY_…`, the only kind Pantheon's CDN lets through. The
        // bundle's own default used to be written over it. `provider: math`
        // in settings, after the preset, only so the test can solve it.
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'challenge.yml', self::CONFIG . 'challenge-pantheon.yml'],
            'settings' => ['challenge' => ['provider' => 'math']],
        ]);

        $cookie = $this->solveChallenge($kernel);

        self::assertSame('STYXKEY_fw_challenge_pass', $cookie->getName());

        $followUp = $this->request('/gated', '198.51.100.1');
        $followUp->cookies->set($cookie->getName(), (string) $cookie->getValue());

        self::assertSame('application reached', $kernel->handle($followUp)->getContent(), 'the library reads the same name');
    }

    public function testAnExplicitCookieNameStillBeatsThePreset(): void
    {
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'challenge.yml', self::CONFIG . 'challenge-pantheon.yml'],
            'settings' => ['challenge' => ['provider' => 'math']],
            'challenge' => ['cookie_name' => 'STYXKEY_site_pass'],
        ]);

        self::assertSame('STYXKEY_site_pass', $this->solveChallenge($kernel)->getName());
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>}>
     */
    public static function provideCookiePathConfigs(): iterable
    {
        yield 'bundle config' => [['challenge' => ['cookie_path' => '/gated']]];
        yield 'the YAML' => [['settings' => ['challenge' => ['cookie_path' => '/gated']]]];
    }

    /**
     * @param array<string, mixed> $config
     *   Bundle config on top of the challenge fixture.
     */
    #[DataProvider('provideCookiePathConfigs')]
    public function testThePassCookieIsScopedToTheCookiePath(array $config): void
    {
        // kanopi/firewall 2.40's `challenge.cookie_path`: on Pantheon a pass
        // sent with every page misses the CDN cache on every page, because the
        // cache is keyed on the STYXKEY_ cookie's value.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']] + $config);

        $cookie = $this->solveChallenge($kernel);

        self::assertSame('/gated', $cookie->getPath());

        $followUp = $this->request('/gated', '198.51.100.1');
        $followUp->cookies->set($cookie->getName(), (string) $cookie->getValue());

        self::assertSame('application reached', $kernel->handle($followUp)->getContent());
    }

    public function testAPassEarnedOutsideTheCookiePathIsSetForTheWholeSite(): void
    {
        // A pass scoped to /search never comes back to /gated, so the visitor
        // would be challenged on every request. The library falls back to `/`
        // and warns; the bundle has to set the cookie where the library said.
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'challenge.yml'],
            'challenge' => ['cookie_path' => '/search'],
        ]);

        self::assertSame('/', $this->solveChallenge($kernel)->getPath());
    }

    public function testThePassTokenLetsTheVisitorThrough(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']]);

        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $submission = Request::create('/_firewall/challenge', 'POST', MathChallengeSolver::solve($interstitial));
        $submission->server->set('REMOTE_ADDR', '198.51.100.1');
        $cookie = $kernel->handle($submission)->headers->getCookies()[0];

        $followUp = $this->request('/gated', '198.51.100.1');
        $followUp->cookies->set($cookie->getName(), (string) $cookie->getValue());

        self::assertSame('application reached', $kernel->handle($followUp)->getContent());
    }

    public function testTheInterstitialsOwnSubmissionGetsTheTokenAsJson(): void
    {
        // The interstitial posts with fetch() and Accept: application/json, and
        // reads the token and the destination from the body. Given a 303 it
        // followed it, failed to parse the page and showed "Incorrect answer"
        // to a visitor who was right (#36).
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']]);

        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $submission = $this->submission(MathChallengeSolver::solve($interstitial));
        $submission->headers->set('Accept', 'application/json');

        $response = $kernel->handle($submission);

        self::assertSame(Response::HTTP_OK, $response->getStatusCode());
        self::assertStringStartsWith('application/json', (string) $response->headers->get('Content-Type'));

        $body = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertSame('/gated', $body['redirect']);
        self::assertIsString($body['token']);

        $cookies = $response->headers->getCookies();
        self::assertCount(1, $cookies);
        self::assertSame($body['token'], $cookies[0]->getValue(), 'the cookie still carries the pass');

        // And the pass works.
        $next = $this->request('/gated', '198.51.100.1');
        $next->cookies->set('fw_challenge_pass', $body['token']);
        self::assertSame(Response::HTTP_OK, $kernel->handle($next)->getStatusCode());
        self::assertStringNotContainsString('challenge_state', (string) $kernel->handle($next)->getContent());
    }

    public function testASolvedMathQuestionCannotBeReplayed(): void
    {
        // kanopi/firewall 2.40 spends a solved math state (kanopi/firewall#511).
        // Before, one solve could be posted again, or handed to other clients,
        // until it expired.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'challenge.yml']]);

        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $solution = MathChallengeSolver::solve($interstitial);

        self::assertSame(Response::HTTP_SEE_OTHER, $kernel->handle($this->submission($solution))->getStatusCode());

        $replay = $kernel->handle($this->submission($solution));

        self::assertSame(Response::HTTP_OK, $replay->getStatusCode(), 'a fresh interstitial, not a pass');
        self::assertSame([], $replay->headers->getCookies());
        self::assertSame('solution_already_used', $this->failureReason($kernel));
    }

    public function testAMathQuestionTakesOnlyMaxAttemptsAnswers(): void
    {
        // A math question has at most 17 answers, so a script could post them
        // all against one question. kanopi/firewall 2.40 refuses the answer
        // after `max_attempts`, right or wrong, unchecked (kanopi/firewall#511).
        // `provider_options` reaches the provider through the bundle.
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'challenge.yml'],
            'challenge' => ['provider_options' => ['max_attempts' => 2]],
        ]);

        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $solution = MathChallengeSolver::solve($interstitial);
        $wrong = ['challenge_answer' => '99'] + $solution;

        for ($attempt = 1; $attempt <= 2; ++$attempt) {
            $kernel->handle($this->submission($wrong));
            self::assertSame('invalid_solution', $this->failureReason($kernel));
        }

        $tooLate = $kernel->handle($this->submission($solution));

        self::assertSame(Response::HTTP_OK, $tooLate->getStatusCode(), 'the right answer, refused');
        self::assertSame([], $tooLate->headers->getCookies());
        self::assertSame('too_many_attempts', $this->failureReason($kernel));
        self::assertMatchesRegularExpression(
            '/\d+\s*\+\s*\d+/',
            (string) $tooLate->getContent(),
            'and a new question to answer instead'
        );
    }

    public function testSubRequestsAreNotEvaluatedTwice(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'), HttpKernelInterface::SUB_REQUEST);

        self::assertSame('application reached', $response->getContent());
    }

    public function testSubRequestsAreEvaluatedWhenAsked(): void
    {
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'block.yml'],
            'listener' => ['only_main_requests' => false],
        ]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'), HttpKernelInterface::SUB_REQUEST);

        self::assertSame(403, $response->getStatusCode());
    }

    public function testObserveModeLetsABlockedRequestThrough(): void
    {
        $kernel = $this->boot([
            'mode' => 'observe',
            'config_files' => [self::CONFIG . 'block.yml'],
        ]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'));

        self::assertSame('application reached', $response->getContent());
    }

    public function testDisabledModeNeverBuildsTheFirewall(): void
    {
        $kernel = $this->boot([
            'mode' => 'disabled',
            // A configuration that throws the moment it is built, so a
            // response proves the firewall was never constructed.
            'config_files' => [self::CONFIG . 'broken-storage.yml'],
        ]);

        self::assertSame('application reached', $kernel->handle($this->request('/'))->getContent());
    }

    public function testAMarkedRequestReadsAsMarkedInThePanel(): void
    {
        // A mark is non-terminal, so the ladder carries on and ends in a
        // default allow. Every unit test recorded the mark on its own, which
        // is how the panel came to say "allowed" here without anything
        // failing (#9).
        $data = $this->panelFor(['config_files' => [self::CONFIG . 'mark.yml']], $this->request('/', '203.0.113.5'));

        self::assertSame('marked', $data['verdict']);
        self::assertSame('needs-captcha', $data['mark']);
        self::assertNull($data['enforced'], 'enforcing, so not "observed only"');
    }

    public function testARetiredIncludeReachesThePanel(): void
    {
        $data = $this->panelFor(
            ['config_files' => [self::CONFIG . 'block.yml', self::CONFIG . 'retired.yml']],
            $this->request('/', '198.51.100.1')
        );

        /** @var array<int, string> $warnings */
        $warnings = $data['config_warnings'];
        self::assertCount(1, $warnings);
        self::assertStringContainsString('retired.yml', $warnings[0]);
    }

    public function testARecordedRequestReadsAsRecordedInThePanel(): void
    {
        $data = $this->panelFor(['config_files' => [self::CONFIG . 'record.yml']], $this->request('/.env'));

        self::assertSame('recorded', $data['verdict']);
        self::assertSame(['name' => 'test-honeypot', 'class' => \Kanopi\Firewall\Plugins\Url::class], $data['rule']);
    }

    public function testAHeldRequestReadsAsTarpittedAndASlowBlockKeepsItsHold(): void
    {
        $held = $this->panelFor($this->tarpitConfig(), $this->request('/', '203.0.113.5'));

        self::assertSame('tarpitted', $held['verdict']);
        self::assertIsArray($held['tarpit']);
        self::assertSame(1, $held['tarpit']['seconds']);
        self::assertTrue($held['tarpit']['held']);

        // Held, then refused: the block is the verdict, and the hold is
        // still on the panel rather than lost behind it.
        $slowBlock = $this->panelFor($this->tarpitConfig(), $this->request('/', '203.0.113.6'));

        self::assertSame('blocked', $slowBlock['verdict']);
        self::assertIsArray($slowBlock['tarpit']);
        self::assertTrue($slowBlock['tarpit']['held']);
    }

    public function testTheSiteAndTheBlockCommandsShareOneBlockListWhereverTheyRun(): void
    {
        // The reason storage_file exists. `.env` carries %kernel.project_dir%,
        // the container resolves it, and the result is an input — so the
        // BlockList behind kanopi:firewall:unblock reads the file the site
        // wrote, even from a working directory that is not the project root.
        $directory = dirname(__DIR__, 2) . '/var/firewall-share-test';
        (new Filesystem())->mkdir($directory);
        $previous = [$_SERVER['FIREWALL_STORAGE_FILE'] ?? null, getcwd()];
        $_SERVER['FIREWALL_STORAGE_FILE'] = '%kernel.project_dir%/var/firewall-share-test/blocked.data';
        chdir(sys_get_temp_dir());

        try {
            $kernel = $this->boot([
                'config_files' => [self::CONFIG . 'block.yml'],
                'settings' => ['storage' => ['type' => \Kanopi\Firewall\Storage\FileStorage::class]],
                'storage_file' => '%env(resolve:FIREWALL_STORAGE_FILE)%',
            ]);

            self::assertSame(403, $kernel->handle($this->request('/', '203.0.113.5'))->getStatusCode());
            self::assertFileExists($directory . '/blocked.data', 'resolved against the project, not the working directory');

            /** @var \Kanopi\FirewallBundle\Firewall\BlockManager $blocks */
            $blocks = $this->service($kernel, 'test.kanopi_firewall.block_manager');

            self::assertNotNull($blocks->lookup('203.0.113.5'), 'the command line sees the block the site wrote');
        } finally {
            if ($previous[0] === null) {
                unset($_SERVER['FIREWALL_STORAGE_FILE']);
            } else {
                $_SERVER['FIREWALL_STORAGE_FILE'] = $previous[0];
            }

            chdir((string) $previous[1]);
            (new Filesystem())->remove($directory);
        }
    }

    public function testTheProfilerPanelReportsTheVerdictAndHealth(): void
    {
        // The collector only runs when the profiler does, so this needs a
        // profiler — not WebProfilerBundle, just FrameworkBundle's.
        $kernel = $this->boot(
            ['config_files' => [self::CONFIG . 'block.yml']],
            ['profiler' => ['enabled' => true, 'collect' => true, 'only_exceptions' => false]],
            false,
            debug: true
        );
        $kernel->handle($this->request('/', '203.0.113.5'));

        /** @var \Kanopi\FirewallBundle\DataCollector\FirewallDataCollector $collector */
        $collector = $this->service($kernel, 'test.kanopi_firewall.data_collector');
        $data = $collector->getData();

        self::assertSame('blocked', $data['verdict']);
        self::assertSame(
            ['name' => 'test-block-ip', 'class' => \Kanopi\Firewall\Plugins\IpAddress::class],
            $data['rule']
        );
        self::assertSame(403, $data['status_code']);
        self::assertSame('exception', $data['mode']);
        self::assertSame([], $data['failed_rules']);
        self::assertSame([], $data['degraded_backends']);
    }

    public function testTheProfilerPanelIsAbsentOutsideDebug(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']]);
        $kernel->boot();

        /** @var \Symfony\Component\DependencyInjection\ContainerInterface $testContainer */
        $testContainer = $kernel->getContainer()->get('test.service_container');

        self::assertFalse($testContainer->has('test.kanopi_firewall.data_collector'));
    }

    public function testFailClosedSurfacesAStartupFailure(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'broken-storage.yml']]);

        $this->expectException(\Kanopi\Firewall\Exception\StorageException::class);

        $kernel->handle($this->request('/'), HttpKernelInterface::MAIN_REQUEST, false);
    }

    public function testFailOpenServesTheRequestUnfiltered(): void
    {
        $kernel = $this->boot([
            'on_startup_failure' => 'fail_open',
            'config_files' => [self::CONFIG . 'broken-storage.yml'],
        ]);

        self::assertSame('application reached', $kernel->handle($this->request('/'))->getContent());
    }

    public function testHttpExceptionModeHandsTheStatusToTheErrorController(): void
    {
        $kernel = $this->boot([
            'blocked_response' => 'http_exception',
            'config_files' => [self::CONFIG . 'block.yml'],
        ]);

        $response = $kernel->handle($this->request('/', '203.0.113.5'));

        // The application's error controller owns the body now. The status
        // crosses over, and so do the caching headers: a host's error page
        // cached at the edge is a block that outlives the ban.
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-store', $response->headers->get('CDN-Cache-Control'));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    public function testTheListenerRunsBeforeRoutingAndAfterRequestValidation(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']]);
        $kernel->boot();

        /** @var \Symfony\Component\EventDispatcher\EventDispatcherInterface $dispatcher */
        $dispatcher = $this->service($kernel, 'event_dispatcher');
        /** @var \Kanopi\FirewallBundle\EventListener\FirewallRequestListener $listener */
        $listener = $this->service($kernel, 'test.kanopi_firewall.request_listener');

        // Force the lazy listener closures to resolve to their services,
        // or the lookup below compares against a closure and finds nothing.
        $dispatcher->getListeners('kernel.request');
        $priority = $dispatcher->getListenerPriority('kernel.request', [$listener, '__invoke']);

        self::assertSame(250, $priority);
        self::assertGreaterThan(32, $priority, 'must outrank RouterListener or the challenge path is unreachable');
        self::assertLessThan(256, $priority, 'ValidateRequestListener should still reject a malformed Host first');
    }

    #[DataProvider('provideCommandNames')]
    public function testEveryCommandIsRegisteredUnderBothItsNames(string $name): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']]);
        $kernel->boot();

        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application($kernel);

        self::assertTrue($application->has('kanopi:firewall:' . $name), 'the canonical name');
        // `kanopi:firewall:` is 17 characters of prefix, and an incident is
        // not the moment to type it.
        self::assertTrue($application->has('kfw:' . $name), 'the short alias');
    }

    #[DataProvider('provideCommandNames')]
    public function testEveryCommandCanRenderItsOwnHelp(string $name): void
    {
        // `%command.full_name%` in a help string is resolved against the
        // application, so a malformed placeholder throws — and it throws
        // only when somebody asks for help, which no other test does.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']]);
        $kernel->boot();

        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application($kernel);
        $application->setAutoExit(false);

        $output = new \Symfony\Component\Console\Output\BufferedOutput();
        $status = $application->run(
            new \Symfony\Component\Console\Input\ArrayInput([
                'command' => 'help',
                'command_name' => 'kanopi:firewall:' . $name,
            ]),
            $output
        );

        self::assertSame(0, $status);
        self::assertStringContainsString('kanopi:firewall:' . $name, $output->fetch());
    }

    /**
     * Every command the bundle registers.
     *
     * Listed by hand rather than read off the application, so that a command
     * silently dropped from the service file fails a test instead of
     * shrinking the list it is checked against.
     *
     * @return iterable<string, array{0: string}>
     */
    public static function provideCommandNames(): iterable
    {
        // Wrappers around the library's bin/ scripts.
        yield 'doctor' => ['doctor'];
        yield 'check' => ['check'];
        yield 'blocks' => ['blocks'];
        yield 'challenge' => ['challenge'];
        yield 'rule' => ['rule'];
        yield 'sources' => ['sources'];
        yield 'migrate' => ['migrate'];
        yield 'log-prune' => ['log-prune'];
        yield 'init' => ['init'];

        // Native: there is no script behind any of these.
        yield 'status' => ['status'];
        yield 'health' => ['health'];
        yield 'rules' => ['rules'];
        yield 'config' => ['config'];
        yield 'block' => ['block'];
        yield 'unblock' => ['unblock'];
        yield 'find-reference' => ['find-reference'];
    }

    public function testTheNativeCommandsRunAgainstTheApplicationsOwnConfiguration(): void
    {
        // End to end through the container: the status report reaches the
        // firewall factory, the config snapshot and the block list, and
        // every one of those is built from the bundle's parameters.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']]);
        $kernel->boot();

        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application($kernel);
        $application->setAutoExit(false);

        $output = new \Symfony\Component\Console\Output\BufferedOutput();
        $status = $application->run(
            new \Symfony\Component\Console\Input\ArrayInput([
                'command' => 'kanopi:firewall:status',
                '--format' => 'json',
            ]),
            $output
        );

        $report = json_decode(trim($output->fetch()), true);

        self::assertSame(0, $status);
        self::assertIsArray($report);
        self::assertTrue($report['firewall_started']);
        self::assertSame('exception', $report['library_mode'], 'the mode the bundle forces');
        self::assertSame(1, $report['rules_enabled']);
    }

    public function testCommandsCanBeTurnedOff(): void
    {
        $kernel = $this->boot([
            'config_files' => [self::CONFIG . 'allow.yml'],
            'commands' => ['enabled' => false],
        ]);
        $kernel->boot();

        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application($kernel);

        self::assertFalse($application->has('kanopi:firewall:doctor'));
    }

    public function testTrustedProxiesAreBridgedOntoBehindProxy(): void
    {
        // The kernel applies framework.trusted_proxies during preBoot(), so
        // by the time anything reads the posture the real, env-resolved
        // list is already in HttpFoundation.
        $kernel = $this->boot(
            ['config_files' => [self::CONFIG . 'allow.yml']],
            ['trusted_proxies' => '192.0.2.1', 'trusted_headers' => ['x-forwarded-for']]
        );
        $kernel->boot();

        /** @var \Kanopi\FirewallBundle\Firewall\ProxyPosture $posture */
        $posture = $this->service($kernel, 'test.kanopi_firewall.proxy_posture');

        self::assertSame(['[global][behind_proxy]' => true], $posture->overrides());
    }

    public function testAnUnconfiguredProxyPostureAssertsNothing(): void
    {
        // FrameworkBundle's own default for kernel.trusted_proxies is the
        // unresolved string "%env(default::SYMFONY_TRUSTED_PROXIES)%", which
        // is why this cannot be decided while the container is built: it
        // looks configured and is not.
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);

        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']]);
        $kernel->boot();

        /** @var \Kanopi\FirewallBundle\Firewall\ProxyPosture $posture */
        $posture = $this->service($kernel, 'test.kanopi_firewall.proxy_posture');

        self::assertSame([], $posture->overrides());
    }

    public function testTheMonologChannelIsRegisteredForTheLibrary(): void
    {
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'allow.yml']], [], true);
        $kernel->boot();

        /** @var \Symfony\Component\DependencyInjection\ContainerInterface $testContainer */
        $testContainer = $kernel->getContainer()->get('test.service_container');

        self::assertSame('replace', $kernel->getContainer()->getParameter('kanopi_firewall.logging.mode'));
        self::assertTrue(
            $testContainer->has('monolog.logger.kanopi_firewall'),
            'the prepend() hook has to declare the channel or nothing lands in it'
        );
    }

    public function testADecisionReachesTheApplicationsMonologChannel(): void
    {
        // The assertion this suite did not have, and the bug it did not
        // catch: the bridge was handed NULL, `apply()` returned early, and
        // the library kept its own handler-less logger. Every decision went
        // nowhere — no audit trail under `enforce`, and nothing at all under
        // `observe`, whose only output is the log — while the bundle
        // reported `logging.mode: replace` and the doctor agreed.
        //
        // Asserting the parameter and the channel service exist was not
        // enough. Only following a real decision to a real handler is.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'block.yml']], [], true);
        $kernel->boot();

        /** @var \Monolog\Logger $channel */
        $channel = $this->service($kernel, 'monolog.logger.kanopi_firewall');
        $handler = new TestHandler(Level::Debug);
        $channel->pushHandler($handler);

        $kernel->handle($this->request('/', '203.0.113.5'));

        self::assertSame(
            'kanopi_firewall',
            LoggingFactory::logger()->getName(),
            'the bridge has to replace the library logger, or nothing it writes is routed'
        );
        self::assertNotSame([], $handler->getRecords(), 'and the decision has to arrive in it');
    }

    public function testARuleServesItsOwnChallengeProvider(): void
    {
        // Until kanopi/firewall 2.26.0 this configuration was refused at
        // `cache:clear` and this test asserted the refusal. The bundle
        // rendered the interstitial itself and had no way to sign the
        // `provider_token` that tells the submission handler which provider
        // to verify against, so a visitor who solved the challenge was
        // challenged again, forever, with nothing above `notice` in the log.
        // That was kanopi/firewall#311, reported from this package.
        //
        // `ChallengeRequiredException` now carries the provider and the
        // signed context, so the whole wiring works — and a test that boots,
        // serves the interstitial and finds the field in it is the only way
        // to know the signing half is actually reaching the visitor.
        $kernel = $this->boot(['config_files' => [self::CONFIG . 'per-rule-provider.yml']]);

        $response = $kernel->handle($this->request('/gated'));
        $content = (string) $response->getContent();

        self::assertSame(200, $response->getStatusCode(), 'an interstitial is a question, not a refusal');
        self::assertStringContainsString('name="challenge_provider"', $content, 'the signed provider field');
        self::assertStringContainsString(
            'altcha',
            $content,
            'served by the provider the rule named, not by challenge.provider'
        );
    }

    /**
     * Fetch a service through the test container.
     *
     * `Kernel::getContainer()` is typed to return the framework's
     * `ContainerInterface`, and `test.service_container` is the alias
     * FrameworkBundle exposes so a test can reach services an application
     * has no business fetching by id.
     */
    private function service(TestKernel $kernel, string $id): object
    {
        /** @var \Symfony\Component\DependencyInjection\ContainerInterface $testContainer */
        $testContainer = $kernel->getContainer()->get('test.service_container');
        /** @var object $service */
        $service = $testContainer->get($id);

        return $service;
    }

    /**
     * Render the interstitial at /gated, solve it, and return the pass cookie.
     */
    private function solveChallenge(TestKernel $kernel): Cookie
    {
        $interstitial = (string) $kernel->handle($this->request('/gated', '198.51.100.1'))->getContent();
        $submission = Request::create('/_firewall/challenge', 'POST', MathChallengeSolver::solve($interstitial));
        $submission->server->set('REMOTE_ADDR', '198.51.100.1');
        $cookies = $kernel->handle($submission)->headers->getCookies();

        self::assertCount(1, $cookies);

        return $cookies[0];
    }

    /**
     * A challenge submission from the visitor who was challenged.
     *
     * @param array<string, string> $fields
     *   The posted form.
     */
    private function submission(array $fields): Request
    {
        $submission = Request::create('/_firewall/challenge', 'POST', $fields);
        $submission->server->set('REMOTE_ADDR', '198.51.100.1');

        return $submission;
    }

    /**
     * Why the last submission was refused.
     */
    private function failureReason(TestKernel $kernel): string
    {
        /** @var DecisionRecorder $recorder */
        $recorder = $this->service($kernel, DecisionRecorder::class);
        $decision = $recorder->getDecision();

        self::assertInstanceOf(ChallengeFailed::class, $decision);

        return $decision->getReason();
    }

    /**
     * Boot a kernel with the given configuration.
     *
     * @param array<string, mixed> $bundleConfig
     *   The `kanopi_firewall` block.
     * @param array<string, mixed> $frameworkConfig
     *   Extra `framework` configuration.
     * @param bool $withMonolog
     *   Whether to install MonologBundle.
     */
    private function boot(
        array $bundleConfig,
        array $frameworkConfig = [],
        bool $withMonolog = false,
        bool $debug = false
    ): TestKernel {
        return new TestKernel($bundleConfig, $frameworkConfig, $withMonolog, $debug);
    }

    /**
     * The panel data for one request through a booted, profiled kernel.
     *
     * @param array<string, mixed> $bundleConfig
     *   The `kanopi_firewall` block.
     *
     * @return array<string, mixed>
     *   What the collector gathered.
     */
    private function panelFor(array $bundleConfig, Request $request): array
    {
        $kernel = $this->boot(
            $bundleConfig,
            ['profiler' => ['enabled' => true, 'collect' => true, 'only_exceptions' => false]],
            false,
            debug: true
        );
        $kernel->handle($request);

        /** @var \Kanopi\FirewallBundle\DataCollector\FirewallDataCollector $collector */
        $collector = $this->service($kernel, 'test.kanopi_firewall.data_collector');

        return $collector->getData();
    }

    /**
     * The tarpit fixture, over a FileStorage the test owns.
     *
     * A tarpit will not start without a backend that counts holds
     * atomically, and InMemoryStorage cannot — so the storage is set here,
     * under the directory tearDown() removes.
     *
     * @return array<string, mixed>
     *   A `kanopi_firewall` block.
     */
    private function tarpitConfig(): array
    {
        $directory = sys_get_temp_dir() . '/kanopi-firewall-bundle-tests/tarpit-' . bin2hex(random_bytes(4));
        (new Filesystem())->mkdir($directory);

        return [
            'config_files' => [self::CONFIG . 'tarpit.yml'],
            'settings' => [
                'storage' => [
                    'type' => \Kanopi\Firewall\Storage\FileStorage::class,
                    'config' => [
                        'storage_file' => $directory . '/blocked.data',
                        'offense_file' => $directory . '/offenses.data',
                    ],
                ],
            ],
        ];
    }

    /**
     * A request from a given address.
     */
    private function request(string $path, string $ip = '198.51.100.1'): Request
    {
        $request = Request::create($path);
        $request->server->set('REMOTE_ADDR', $ip);

        return $request;
    }
}
