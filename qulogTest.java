///usr/bin/env jbang "$0" "$@" ; exit $?

// Tests for qulog.java. Run with: jbang qulogTest.java

//SOURCES qulog.java
//DEPS org.junit.jupiter:junit-jupiter:5.11.4
//DEPS org.junit.platform:junit-platform-console-standalone:1.11.4
//DEPS org.assertj:assertj-core:3.27.3

import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.platform.console.ConsoleLauncher;

import picocli.CommandLine.Help;
import picocli.CommandLine.Help.Ansi;


class qulogTest {

	public static void main(final String... args) {
		ConsoleLauncher.main("execute", "--disable-banner", "--select-class", qulogTest.class.getName());
	}

	/**
	 * Exit code and captured output of the command line execution.
	 */
	record Result(int exitCode, String out, String err) {
	}

	/**
	 * Execute the command line with given arguments and capture its output. ANSI colors are
	 * disabled, because picocli adds them to the help when tests run in a terminal.
	 */
	static Result execute(final String... args) {

		final var out = new StringWriter();
		final var err = new StringWriter();
		final var exitCode = qulog
			.newCommandLine()
			.setColorScheme(Help.defaultColorScheme(Ansi.OFF))
			.setOut(new PrintWriter(out))
			.setErr(new PrintWriter(err))
			.execute(args);

		return new Result(exitCode, out.toString(), err.toString());
	}

	@Nested
	class LogEntryFormat {

		@Test
		void test_logEntryIsFormattedAsSyslogFrame() {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "proc", 123);
			final var category = new LogCategory("Cat");
			final var messageId = UUID.randomUUID();
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 0, 0, 0, ZoneOffset.ofHours(2));

			final var sd = new LogStructuredData(source, application, category, "user", messageId);
			final var entry = new LogEntry(LogLevel.INFO, datetime, source, application, sd, "hello", messageId);

			assertThat(entry.toString())
				.startsWith("<14>1 2025-07-01T11:00:00+02:00 host proc 123 " + messageId + " [qulog@event ")
				.endsWith("] hello\n");
		}
	}

	@Nested
	class HelpOption {

		@Test
		void test_helpOptionPrintsUsage() {

			final var result = execute("--help");

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.startsWith("Usage: qulog ")
				.contains("--help")
				.contains("-V, --version")
				.contains("-h, --host=<address>");
			assertThat(result.err())
				.isEmpty();
		}

		@Test
		void test_helpOptionPrintsSubcommandUsage() {

			final var result = execute("test", "--help");

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.contains("Usage: qulog test ");
			assertThat(result.err())
				.isEmpty();
		}
	}

	@Nested
	class VersionOption {

		@Test
		void test_versionOptionPrintsVersion() {

			final var result = execute("--version");

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.isEqualToNormalizingNewlines(qulog.VERSION + "\n");
			assertThat(result.err())
				.isEmpty();
		}

		@Test
		void test_shortVersionOptionPrintsVersion() {

			final var result = execute("-V");

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.isEqualToNormalizingNewlines(qulog.VERSION + "\n");
		}

		@Test
		void test_versionOptionPrintsVersionForSubcommand() {

			final var result = execute("journal", "--version");

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.isEqualToNormalizingNewlines(qulog.VERSION + "\n");
		}
	}
}
