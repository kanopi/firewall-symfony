<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-symfony package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\FirewallBundle\Tests\Unit\Command;

use Kanopi\FirewallBundle\Command\AbstractScriptCommand;
use Kanopi\FirewallBundle\Command\BlocksCommand;
use Kanopi\FirewallBundle\Command\ChallengeCommand;
use Kanopi\FirewallBundle\Command\CheckCommand;
use Kanopi\FirewallBundle\Command\DoctorCommand;
use Kanopi\FirewallBundle\Command\EffectiveConfig;
use Kanopi\FirewallBundle\Command\InitCommand;
use Kanopi\FirewallBundle\Command\LogPruneCommand;
use Kanopi\FirewallBundle\Command\MigrateCommand;
use Kanopi\FirewallBundle\Command\RuleCommand;
use Kanopi\FirewallBundle\Command\ScriptRunner;
use Kanopi\FirewallBundle\Command\StorageFileWiring;
use Kanopi\FirewallBundle\Diagnostics\IntegrationDoctor;
use Kanopi\FirewallBundle\Command\SourcesCommand;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(AbstractScriptCommand::class)]
#[CoversClass(BlocksCommand::class)]
#[CoversClass(ChallengeCommand::class)]
#[CoversClass(CheckCommand::class)]
#[CoversClass(InitCommand::class)]
#[CoversClass(LogPruneCommand::class)]
#[CoversClass(MigrateCommand::class)]
#[CoversClass(RuleCommand::class)]
#[CoversClass(SourcesCommand::class)]
final class ScriptCommandTest extends TestCase
{
    /**
     * Directory holding the stand-in scripts.
     */
    private const BIN = __DIR__ . '/../../Fixtures/bin';

    /**
     * The library's real scripts.
     */
    private const LIBRARY_BIN = __DIR__ . '/../../../vendor/kanopi/firewall/bin';

    /**
     * Options a wrapper handles itself rather than forwarding as named.
     *
     * `config` becomes the script's config paths, `quiet-output` and
     * `quiet-checks` become its `--quiet` (Symfony Console owns `--quiet`),
     * and `integration-only` and `no-env` are the bundle's own.
     */
    private const WRAPPER_OPTIONS = ['config', 'quiet-output', 'quiet-checks', 'integration-only', 'no-env'];

    /**
     * Project directories project() made, for tearDown() to remove.
     *
     * @var array<int, string>
     */
    private array $projects = [];

    /**
     * {@inheritdoc}
     */
    protected function tearDown(): void
    {
        (new \Symfony\Component\Filesystem\Filesystem())->remove($this->projects);
    }

    public function testTheConfiguredPathsAreAppendedAsBareArguments(): void
    {
        $tester = $this->tester(new BlocksCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute([]);

        self::assertStringContainsString('ARGS:/etc/firewall.yml', $tester->getDisplay());
    }

    public function testTheOptionStyleIsUsedWhereTheScriptDemandsIt(): void
    {
        // `firewall-check` is the only script that will not take bare paths,
        // and the only one where getting it wrong is silent: it would read
        // the path as something else and report on an empty ruleset.
        $tester = $this->tester(new CheckCommand(...$this->collaborators(['/etc/a.yml', '/etc/b.yml'])));

        $tester->execute([]);

        self::assertStringContainsString('ARGS:--config=/etc/a.yml|--config=/etc/b.yml', $tester->getDisplay());
    }

    public function testDeclaredOptionsAreForwardedAndUndeclaredOnesAreRejected(): void
    {
        // The whole reason the wrappers declare their options: a mistyped
        // one is caught here rather than reaching the script and being
        // ignored.
        $tester = $this->tester(new CheckCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--ip' => '203.0.113.5', '--url' => '/wp-admin/', '--explain' => true]);

        self::assertStringContainsString('--ip=203.0.113.5', $tester->getDisplay());
        self::assertStringContainsString('--url=/wp-admin/', $tester->getDisplay());
        self::assertStringContainsString('--explain', $tester->getDisplay());

        $this->expectException(\Symfony\Component\Console\Exception\InvalidOptionException::class);
        $tester->execute(['--lnit' => true]);
    }

    #[DataProvider('provideScriptCommands')]
    public function testEveryOptionIsOneTheLibrarysScriptAccepts(AbstractScriptCommand $command): void
    {
        // The other tests run the wrappers against stand-in scripts, which
        // accept anything. The library's scripts refuse an option they don't
        // know with exit 2, so a declared option the script doesn't have is a
        // command that can only fail: `kanopi:firewall:rule --lint` was one
        // (#38). Checked against each real script's --help.
        $script = (new \ReflectionMethod($command, 'script'))->invoke($command);
        self::assertIsString($script);

        $help = (string) shell_exec(sprintf(
            '%s %s --help 2>&1',
            escapeshellarg(PHP_BINARY),
            escapeshellarg(self::LIBRARY_BIN . '/' . $script)
        ));
        self::assertStringContainsString('--', $help, sprintf('%s --help should list its options', $script));

        foreach ($command->getDefinition()->getOptions() as $option) {
            if (in_array($option->getName(), self::WRAPPER_OPTIONS, true)) {
                continue;
            }

            self::assertStringContainsString(
                '--' . $option->getName(),
                $help,
                sprintf('%s forwards --%s, which %s does not accept', $command::class, $option->getName(), $script)
            );
        }
    }

    /**
     * @return iterable<string, array{AbstractScriptCommand}>
     */
    public static function provideScriptCommands(): iterable
    {
        $collaborators = [new ScriptRunner(self::BIN), new EffectiveConfig(['/etc/firewall.yml'], [])];

        yield 'blocks' => [new BlocksCommand(...$collaborators)];
        yield 'challenge' => [new ChallengeCommand(...$collaborators)];
        yield 'check' => [new CheckCommand(...$collaborators)];
        yield 'doctor' => [new DoctorCommand(
            ...[...$collaborators, (new \ReflectionClass(IntegrationDoctor::class))->newInstanceWithoutConstructor()]
        )];
        yield 'init' => [new InitCommand(...$collaborators)];
        yield 'log-prune' => [new LogPruneCommand(...$collaborators)];
        yield 'migrate' => [new MigrateCommand(...$collaborators)];
        yield 'rule' => [new RuleCommand(...$collaborators)];
        yield 'sources' => [new SourcesCommand(...$collaborators)];
    }

    public function testOptionsThatWereNotGivenAreNotForwarded(): void
    {
        // Symfony reports every declared option, set or not. Forwarding them
        // blindly would hand the script `--json` nobody asked for and change
        // its output format.
        $tester = $this->tester(new CheckCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute([]);

        self::assertStringNotContainsString('--json', $tester->getDisplay());
        self::assertStringNotContainsString('--ip=', $tester->getDisplay());
    }

    public function testARepeatableOptionIsForwardedOncePerValue(): void
    {
        $tester = $this->tester(new BlocksCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--lift' => ['203.0.113.1', '203.0.113.2']]);

        self::assertStringContainsString('--lift=203.0.113.1|--lift=203.0.113.2', $tester->getDisplay());
    }

    public function testAnEmptyValueIsNotForwardedAsAnEmptyOption(): void
    {
        // `--find=` would be a different question from not asking.
        $tester = $this->tester(new BlocksCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--find' => '', '--lift' => ['']]);

        self::assertStringNotContainsString('--find', $tester->getDisplay());
        self::assertStringNotContainsString('--lift', $tester->getDisplay());
    }

    public function testTheActionAndRuleNameStayInFrontOfTheConfigPaths(): void
    {
        // `firewall-rule` reads its action from the first bare word and its
        // rule name from the second, so a name after the config would be
        // read as another config file and rejected as "not found".
        $tester = $this->tester(new RuleCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['action' => 'remove', 'rule-name' => 'office']);

        self::assertStringContainsString('ARGS:remove|office|/etc/firewall.yml', $tester->getDisplay());
    }

    public function testAnActionWithNoRuleNameStillLeadsTheArguments(): void
    {
        $tester = $this->tester(new RuleCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['action' => 'add', '--ip' => ['203.0.113.9'], '--name' => 'office']);

        self::assertStringContainsString(
            'ARGS:add|--name=office|--ip=203.0.113.9|/etc/firewall.yml',
            $tester->getDisplay()
        );
    }

    public function testTheRuleCommandSeesOnlyTheRealFilesOnDisk(): void
    {
        // It edits configuration: it places its managed file beside the
        // first config it is given and lists rules as things you can remove
        // by name. A synthetic file would put the managed file in the temp
        // directory and offer rules nothing can edit.
        $tester = $this->tester(new RuleCommand(...$this->collaborators(
            ['/etc/firewall.yml', ['global' => ['banning_status_code' => 429]]],
            ['[challenge][secret]' => 's3cret']
        )));

        $tester->execute(['action' => 'list']);

        self::assertStringContainsString('ARGS:list|/etc/firewall.yml', $tester->getDisplay());
    }

    public function testEveryOtherCommandSeesTheConfigurationTheListenerRuns(): void
    {
        // Not passing these is what made the doctor report a fatal error
        // about a healthy application: the secret lives in bundle config,
        // which is a container array the child process cannot see.
        $tester = $this->tester(new BlocksCommand(...$this->collaborators(
            ['/etc/firewall.yml', ['global' => ['banning_status_code' => 429]]],
            ['[challenge][secret]' => 's3cret']
        )));

        $tester->execute([]);

        self::assertMatchesRegularExpression(
            '#ARGS:/etc/firewall\.yml\|\S+\|\S+#',
            $tester->getDisplay(),
            'the real file, then the settings array, then the overrides'
        );
    }

    public function testAnExplicitConfigOptionReplacesTheConfiguredPaths(): void
    {
        $tester = $this->tester(new BlocksCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--config' => ['/tmp/other.yml']]);

        $display = $tester->getDisplay();
        self::assertStringContainsString('ARGS:/tmp/other.yml', $display);
        self::assertStringNotContainsString('/etc/firewall.yml', $display);
    }

    public function testNothingConfiguredIsRefusedRatherThanRunAgainstTheDefaults(): void
    {
        // The library's defaults contain no rules, so a command that
        // "worked" here would report on a firewall that allows everything.
        $tester = $this->tester(new BlocksCommand(...$this->collaborators([])));

        self::assertSame(2, $tester->execute([]));
        self::assertStringContainsString('needs a configuration file', $tester->getDisplay());
    }

    public function testACheckWithNothingConfiguredCannotReadAsChallenged(): void
    {
        // To firewall-check, 2 is the challenged verdict. A gate asserting
        // that a URL is challenged must not pass on an application with no
        // rules, so the check takes the script's own code for an unreadable
        // configuration instead.
        $tester = $this->tester(new CheckCommand(...$this->collaborators([])));

        self::assertSame(CheckCommand::EXIT_USAGE, $tester->execute([]));
        self::assertStringContainsString('needs a configuration file', $tester->getDisplay());
    }

    public function testTheCheckForwardsAScriptNameForADirectlyServedFile(): void
    {
        $tester = $this->tester(new CheckCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--url' => '/wp-login.php', '--script-name' => '/wp-login.php']);

        self::assertStringContainsString('--url=/wp-login.php|--script-name=/wp-login.php', $tester->getDisplay());
    }

    public function testACommandThatWritesConfigurationSaysWhyItNeedsARealFile(): void
    {
        $tester = $this->tester(new RuleCommand(...$this->collaborators([['plugins' => []]])));

        self::assertSame(2, $tester->execute(['action' => 'list']));
        self::assertStringContainsString('kanopi_firewall.settings', $tester->getDisplay());
        self::assertStringContainsString('nothing can edit it', $tester->getDisplay());
    }

    public function testTheCommandThatWritesAConfigurationIsGivenNone(): void
    {
        // `firewall-init` writes a configuration rather than reading one, so
        // nothing is dumped for it and no secret is passed.
        $tester = $this->tester(new InitCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--platform' => 'drupal', '--mode' => 'log']);

        self::assertStringContainsString('ARGS:--platform=drupal|--mode=log', $tester->getDisplay());
        self::assertStringNotContainsString('/etc/firewall.yml', $tester->getDisplay());
    }

    public function testInitWiresTheStoragePathAfterWritingFileStorage(): void
    {
        $project = $this->project();
        $tester = $this->tester(new InitCommand(...[...$this->collaborators([]), new StorageFileWiring($project)]));

        self::assertSame(0, $tester->execute(['--platform' => 'drupal']));

        self::assertStringContainsString('Added FIREWALL_STORAGE_FILE to .env.', $tester->getDisplay());
        self::assertFileExists($project . '/.env');
        self::assertStringNotContainsString('no-env', $tester->getDisplay(), 'a bundle option, not the script\'s');
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>}>
     */
    public static function provideRunsThatLeaveTheApplicationAlone(): iterable
    {
        yield '--print writes nothing' => [['--print' => true]];
        yield '--no-env asks for the YAML alone' => [['--no-env' => true]];
        yield 'redis has no file to place' => [['--storage' => 'redis']];
        yield 'nor does a database' => [['--storage' => 'database']];
        yield 'a script that failed wrote no YAML to wire' => [['forward' => ['--exit=2']]];
    }

    /**
     * @param array<string, mixed> $input
     */
    #[DataProvider('provideRunsThatLeaveTheApplicationAlone')]
    public function testInitLeavesTheApplicationAloneWhenItShould(array $input): void
    {
        $project = $this->project();
        $tester = $this->tester(new InitCommand(...[...$this->collaborators([]), new StorageFileWiring($project)]));

        $tester->execute($input);

        self::assertFileDoesNotExist($project . '/.env');
        self::assertDirectoryDoesNotExist($project . '/var/firewall');
    }

    public function testTheCommandThatTakesNoConfigurationHasNoConfigOption(): void
    {
        self::assertFalse((new InitCommand(...$this->collaborators([])))->getDefinition()->hasOption('config'));
    }

    #[DataProvider('provideQuietCommands')]
    public function testSymfonysOwnQuietIsNotTheScriptsQuiet(string $class): void
    {
        // Symfony Console owns `--quiet` for its own verbosity, so it cannot
        // be redeclared. The rename is the only way the script's flag stays
        // reachable at all.
        /** @var AbstractScriptCommand $command */
        $command = new $class(...$this->collaborators(['/etc/firewall.yml']));
        $tester = $this->tester($command);

        $tester->execute(['--quiet-output' => true]);

        self::assertStringContainsString('--quiet', $tester->getDisplay());
    }

    /**
     * @return iterable<string, array{0: class-string}>
     */
    public static function provideQuietCommands(): iterable
    {
        yield 'sources' => [SourcesCommand::class];
        yield 'migrate' => [MigrateCommand::class];
        yield 'log-prune' => [LogPruneCommand::class];
    }

    public function testTheEscapeHatchStillReachesTheScript(): void
    {
        // An option added upstream has to be usable before this bundle is
        // updated for it.
        $tester = $this->tester(new MigrateCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--dry-run' => true, 'forward' => ['--not-declared-yet']]);

        self::assertStringContainsString('ARGS:--dry-run|--not-declared-yet|/etc/firewall.yml', $tester->getDisplay());
    }

    public function testTheScriptsExitCodeIsWhatTheCommandReturns(): void
    {
        // `firewall-migrate --dry-run` returns 3 for "changes pending" so a
        // deploy can gate on it. Collapsing that would break the contract.
        $tester = $this->tester(new MigrateCommand(...$this->collaborators(['/etc/firewall.yml'])));

        self::assertSame(3, $tester->execute(['forward' => ['--exit=3']]));
    }

    public function testEverySourcesOptionReachesTheScript(): void
    {
        $tester = $this->tester(new SourcesCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--force' => true, '--dry-run' => true, '--cache-dir' => '/var/cache/fw']);

        self::assertStringContainsString(
            'ARGS:--force|--dry-run|--cache-dir=/var/cache/fw|/etc/firewall.yml',
            $tester->getDisplay()
        );
    }

    public function testEveryLogPruneOptionReachesTheScript(): void
    {
        $tester = $this->tester(new LogPruneCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute(['--days' => '30', '--dry-run' => true]);

        self::assertStringContainsString('ARGS:--dry-run|--days=30|/etc/firewall.yml', $tester->getDisplay());
    }

    public function testEveryChallengeOptionReachesTheScript(): void
    {
        $tester = $this->tester(new ChallengeCommand(...$this->collaborators(['/etc/firewall.yml'])));

        $tester->execute([
            '--revoke-nonce' => 'abc123',
            '--expires' => '1893456000',
            '--reason' => 'Shared in a ticket',
            '--json' => true,
        ]);

        self::assertStringContainsString(
            'ARGS:--json|--revoke-nonce=abc123|--expires=1893456000|--reason=Shared in a ticket|/etc/firewall.yml',
            $tester->getDisplay()
        );
    }

    public function testTheChallengeCommandSeesTheSecretTheListenerSignsWith(): void
    {
        // A pass only decodes against the secret that signed it, and that
        // secret is usually bundle config. The YAML alone would report every
        // real pass as "not signed by this configuration".
        $tester = $this->tester(new ChallengeCommand(...$this->collaborators(
            ['/etc/firewall.yml'],
            ['[challenge][secret]' => 's3cret']
        )));

        $tester->execute(['--inspect' => 'TOKEN']);

        self::assertMatchesRegularExpression(
            '#ARGS:--inspect=TOKEN\|/etc/firewall\.yml\|\S+#',
            $tester->getDisplay(),
            'the real file, then the overrides'
        );
    }

    public function testNoChallengeActionIsRefusedBeforeTheScriptRuns(): void
    {
        $before = $this->tempFileCount();
        $tester = $this->tester(new ChallengeCommand(...$this->collaborators(
            ['/etc/firewall.yml'],
            ['[challenge][secret]' => 's3cret']
        )));

        self::assertSame(2, $tester->execute(['--reason' => 'no action given']));
        self::assertStringContainsString('Nothing to do', $tester->getDisplay());
        self::assertStringNotContainsString('ARGS:', $tester->getDisplay(), 'the script never ran');
        self::assertSame($before, $this->tempFileCount(), 'and no config carrying the secret was written');
    }

    public function testTwoChallengeActionsAreRefusedRatherThanOrderedForTheOperator(): void
    {
        // `--revoke` and `--restore` together is somebody midway through
        // changing their mind. Picking an order for them is how the wrong one
        // ends up being the one that ran.
        $tester = $this->tester(new ChallengeCommand(...$this->collaborators(['/etc/firewall.yml'])));

        self::assertSame(2, $tester->execute(['--revoke' => 'TOKEN', '--restore' => 'abc123']));
        self::assertStringContainsString('--revoke and --restore', $tester->getDisplay());
        self::assertStringNotContainsString('ARGS:', $tester->getDisplay());
    }

    public function testAChallengeActionThroughTheEscapeHatchIsLeftToTheScript(): void
    {
        // The passthrough exists for options this bundle has not declared
        // yet; counting only the declared ones would refuse it.
        $tester = $this->tester(new ChallengeCommand(...$this->collaborators(['/etc/firewall.yml'])));

        self::assertSame(0, $tester->execute(['forward' => ['--status=abc123']]));
        self::assertStringContainsString('ARGS:--status=abc123|/etc/firewall.yml', $tester->getDisplay());
    }

    public function testTheTemporaryFilesAreGoneAfterwards(): void
    {
        // They can carry a resolved `challenge.secret`, which is why they
        // are created 0600 and deleted in a `finally`.
        $before = $this->tempFileCount();

        $tester = $this->tester(new BlocksCommand(...$this->collaborators(
            [['plugins' => []]],
            ['[challenge][secret]' => 's3cret']
        )));
        $tester->execute([]);

        self::assertSame($before, $this->tempFileCount());
    }

    /**
     * The collaborators every wrapper takes.
     *
     * @param array<int, string|array<string, mixed>> $configs
     *   The bundle's config inputs.
     * @param array<string, mixed> $overrides
     *   The bundle's overrides.
     *
     * @return array{0: ScriptRunner, 1: EffectiveConfig}
     *   Ready to spread into a constructor.
     */
    private function collaborators(array $configs, array $overrides = []): array
    {
        return [new ScriptRunner(self::BIN), new EffectiveConfig($configs, $overrides)];
    }

    /**
     * An empty project directory, removed after the test.
     */
    private function project(): string
    {
        $project = sys_get_temp_dir() . '/kanopi-firewall-init-' . bin2hex(random_bytes(4));
        (new \Symfony\Component\Filesystem\Filesystem())->mkdir($project);
        $this->projects[] = $project;

        return $project;
    }

    /**
     * A tester for one command, with no application around it.
     *
     * Deliberately no `Application`: this package is tested against Symfony
     * 6.4, 7.4 and 8.1, and there is no one way to register a command in all
     * three — `Application::add()` was removed in 8, and `addCommand()` does
     * not exist in 6.4. A command does not need an application to run, only
     * to render `%command.full_name%` in its help, which is what
     * `Integration\ConsoleCommandTest` covers through the real console.
     */
    private function tester(Command $command): CommandTester
    {
        $command->setName('kanopi:firewall:test');

        return new CommandTester($command);
    }

    /**
     * How many of the bundle's temp files exist.
     */
    private function tempFileCount(): int
    {
        return count((array) glob(sys_get_temp_dir() . '/kanopi-firewall-effective-*'));
    }
}
