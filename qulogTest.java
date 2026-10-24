///usr/bin/env jbang "$0" "$@" ; exit $?

// Tests for qulog.java. Run with: jbang qulogTest.java

//SOURCES qulog.java
//DEPS org.junit.jupiter:junit-jupiter:5.11.4
//DEPS org.junit.platform:junit-platform-console-standalone:1.11.4
//DEPS org.assertj:assertj-core:3.27.3

import static java.time.temporal.ChronoUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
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

	/**
	 * Create a parsed journal entry, in the same form as qulog gets it from the JSON parser. The
	 * arguments are pairs of field name and value, e.g. json("_COMM", "sudo", "MESSAGE", "text").
	 * Values can be null, the same as in journal entries with too large fields.
	 */
	static Map<String, Object> json(final Object... keysAndValues) {

		if (keysAndValues.length % 2 != 0) {
			throw new IllegalArgumentException("Expected pairs of key and value");
		}

		final var json = new LinkedHashMap<String, Object>();
		for (int i = 0; i < keysAndValues.length; i += 2) {
			json.put((String) keysAndValues[i], keysAndValues[i + 1]);
		}

		return json;
	}

	@Nested
	class LogEntryFormat {

		/**
		 * Create a log entry with fixed test values, except the date and time.
		 */
		LogEntry newLogEntry(final OffsetDateTime datetime, final UUID messageId) {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "proc", 123);
			final var category = new LogCategory("Cat");
			final var sd = new LogStructuredData(source, application, category, "user", messageId);

			return new LogEntry(LogLevel.INFO, datetime, source, application, sd, "hello", messageId);
		}

		@Test
		void test_logEntryIsFormattedAsSyslogFrame() {

			final var messageId = UUID.randomUUID();
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageId);
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:22:33+02:00 host proc 123 " + messageId + " [qulog@event ")
				.endsWith("] hello\n");
		}

		@Test
		void test_timestampHasSecondsWhenSecondsAreZero() {

			final var messageId = UUID.randomUUID();
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 0, 0, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageId);
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:00:00+02:00 ");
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

	@Nested
	class EventDateTime {

		@Test
		void test_eventDateTimeIsCurrentTimeWhenJournalTimestampIsMissing() {

			final var before = Instant.now().truncatedTo(SECONDS);
			final var datetime = qulog.getEventDateTime();
			final var after = Instant.now();

			assertThat(datetime.toInstant())
				.isBetween(before, after);
		}

		@Test
		void test_eventDateTimeIsReadFromJournalTimestamp() {

			final var json = json("__REALTIME_TIMESTAMP", "1763028417356088");
			final var datetime = qulog.getEventDateTime(json);

			assertThat(datetime.toInstant())
				.isEqualTo(Instant.parse("2025-11-13T10:06:57Z"));
		}
	}

	@Nested
	class RulesSample {

		static final Path RULES_FILE = Path.of("rules-sample.js");

		@Test
		void test_entryWithoutSyslogIdentifierIsIgnored() throws Exception {

			final var json = json("MESSAGE", "hello");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);

				assertThat(result.isNull())
					.isTrue();
			}
		}

		@Test
		void test_fireholEventIsDetectedBySyslogIdentifier() throws Exception {

			final var json = json("SYSLOG_IDENTIFIER", "FireHOL");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);
				final var application = result.getMember("application").asString();

				assertThat(application)
					.isEqualTo("FireHOL");
			}
		}

		@Test
		void test_sudoMessageIsParsed() throws Exception {

			final var json = json(
				"_COMM", "sudo",
				"_CMDLINE", "sudo ls",
				"MESSAGE", "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/ls");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);
				final var message = result.getMember("message").asString();

				assertThat(message)
					.isEqualTo("User bob executed command as root: /usr/bin/ls");
			}
		}

		@Test
		void test_sudoMessageInUnknownFormatDoesNotFail() throws Exception {

			final var json = json(
				"_COMM", "sudo",
				"_CMDLINE", "sudo FOO=bar ls",
				"MESSAGE", "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; ENV=FOO=bar ; COMMAND=/usr/bin/ls");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);
				final var application = result.getMember("application").asString();
				final var hasMessage = result.hasMember("message");

				assertThat(application)
					.isEqualTo("Sudo");
				assertThat(hasMessage)
					.isFalse();
			}
		}
	}
}
