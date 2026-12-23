///usr/bin/env jbang "$0" "$@" ; exit $?

// Tests for qulog.java. Run with: jbang qulogTest.java

//SOURCES qulog.java
//DEPS org.junit.jupiter:junit-jupiter:5.11.4
//DEPS org.junit.platform:junit-platform-console-standalone:1.11.4
//DEPS org.assertj:assertj-core:3.27.3
//FILES META-INF/services/org.junit.platform.launcher.TestExecutionListener=test-resources/META-INF/services/org.junit.platform.launcher.TestExecutionListener

import static java.net.InetAddress.getLoopbackAddress;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.time.temporal.ChronoUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.entry;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.platform.console.ConsoleLauncher;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.TestPlan;

import org.mozilla.javascript.Context;
import org.mozilla.javascript.RhinoException;

import picocli.CommandLine.Help;
import picocli.CommandLine.Help.Ansi;
import picocli.CommandLine.Model.OptionSpec;


public class qulogTest {

	public static void main(final String... args) {
		ConsoleLauncher.main("execute", "--disable-banner", "--select-class", qulogTest.class.getName());
	}

	/**
	 * Exit code and captured output of the command line execution.
	 */
	record Result(int exitCode, String out, String err) {}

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
	 * Execute the command line the same as {@link #execute(String...)}, but with the given text as
	 * the standard input.
	 */
	static Result executeWithStdin(final String stdin, final String... args) {

		final var originalStdin = System.in;
		final var input = new ByteArrayInputStream(stdin.getBytes(UTF_8));

		System.setIn(input);

		try {
			return execute(args);
		} finally {
			System.setIn(originalStdin);
		}
	}

	/**
	 * Fake QuLog Center Log Receiver. It listens on a free local TCP port and collects all received
	 * syslog frames, one frame per line, the same as the real Log Receiver. Connections are handled
	 * one after another. Read the results after {@link #close()}, so all frames are received.
	 */
	static class LogReceiver implements AutoCloseable {

		/**
		 * How long {@link #close()} waits for the next connection. A client can open a new
		 * connection just before the close (e.g. after the idle timeout), and its frames must be
		 * received too.
		 */
		private static final int ACCEPT_TIMEOUT_MS = 100;

		private volatile boolean closing;
		private volatile Socket connection;

		private final ServerSocket server;
		private final boolean closeAfterFrame;
		private final List<String> frames = new CopyOnWriteArrayList<>();
		private final AtomicInteger connectionsWithFrames = new AtomicInteger();
		private final AtomicInteger closedConnections = new AtomicInteger();
		private final Thread thread;

		LogReceiver() throws IOException {
			this(false);
		}

		/**
		 * Create a Log Receiver which closes each connection after the first received frame, the
		 * same as the real Log Receiver which was restarted.
		 * 
		 * @param closeAfterFrame close each connection after the first received frame
		 */
		LogReceiver(final boolean closeAfterFrame) throws IOException {
			this(0, closeAfterFrame);
		}

		/**
		 * Create a Log Receiver on the given port, e.g. to start it later on the port which the
		 * tested code already uses.
		 *
		 * @param port the local TCP port, 0 for any free port
		 * @param closeAfterFrame close each connection after the first received frame
		 */
		LogReceiver(final int port, final boolean closeAfterFrame) throws IOException {
			this.server = new ServerSocket(port, 50, getLoopbackAddress());
			this.server.setSoTimeout(ACCEPT_TIMEOUT_MS);
			this.closeAfterFrame = closeAfterFrame;
			this.thread = new Thread(this::receive, "log-receiver");
			this.thread.start();
		}

		int port() {
			return server.getLocalPort();
		}

		/**
		 * Find a local TCP port which is free now, so the Log Receiver can be started on it later.
		 *
		 * @return The free local TCP port.
		 */
		static int freePort() throws IOException {
			try (final var socket = new ServerSocket(0, 1, getLoopbackAddress())) {
				return socket.getLocalPort();
			}
		}

		InetSocketAddress address() {
			return new InetSocketAddress(getLoopbackAddress(), port());
		}

		List<String> frames() {
			return frames;
		}

		/**
		 * Get the number of connections which sent at least one frame. The qulog init opens one
		 * more connection without frames, which is not counted.
		 * 
		 * @return Number of connections which sent at least one frame.
		 */
		int connectionsWithFrames() {
			return connectionsWithFrames.get();
		}

		int closedConnections() {
			return closedConnections.get();
		}

		private void receive() {
			while (true) {

				final Socket socket;

				try {
					socket = server.accept();
				} catch (SocketTimeoutException e) {
					if (closing) {
						return; // no new connection for a while, so all frames are received
					}
					continue;
				} catch (IOException e) {
					return; // server socket closed
				}

				connection = socket;

				try (socket; final var in = qulog.reader(socket.getInputStream())) {
					receiveFrames(in);
				} catch (IOException e) {
					// connection is broken, so wait for the next one
				}

				closedConnections.incrementAndGet();
			}
		}

		private void receiveFrames(final BufferedReader in) throws IOException {

			var line = in.readLine();

			if (line != null) {
				connectionsWithFrames.incrementAndGet();
			}

			while (line != null) {

				frames.add(line + "\n");

				if (closeAfterFrame) {
					return;
				} else {
					line = in.readLine();
				}
			}
		}

		@Override
		public void close() throws Exception {
			closing = true;
			thread.join();
			server.close();
		}

		/**
		 * Stop at once, also when a client keeps its connection open, the same as the real Log
		 * Receiver which is stopped. The frames which were received before are kept.
		 */
		void stop() throws Exception {

			closing = true;
			server.close();

			final var socket = connection;

			if (socket != null) {
				socket.close();
			}

			thread.join();
		}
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
		 * Create a log entry with fixed test values, except the date and time and the message.
		 */
		LogEntry newLogEntry(final OffsetDateTime datetime, final String messageType, final String message) {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "proc", 123);
			final var category = new LogCategory("Cat");
			final var sd = new LogStructuredData(source, application, category, "user", messageType);

			return new LogEntry(LogLevel.INFO, datetime, source, application, sd, message, messageType);
		}

		@Test
		void test_logEntryIsFormattedAsSyslogFrame() {

			final var messageType = "123e4567e89b12d3a456426614174000";
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageType, "hello");
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:22:33+02:00 host proc 123 123e4567e89b12d3a456426614174000 [qulog@event ")
				.contains("message_id=\"123e4567e89b12d3a456426614174000\"")
				.endsWith("] hello\n");
		}

		@Test
		void test_timestampHasSecondsWhenSecondsAreZero() {

			final var messageType = "QLSM-test";
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 0, 0, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageType, "hello");
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:00:00+02:00 ");
		}

		@Test
		void test_lineBreaksInMessageAreReplacedWithSpaces() {

			final var messageType = "QLSM-test";
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageType, "one\ntwo\r\nthree\rfour");
			final var frame = entry.toString();
			final var lineBreakIndex = frame.indexOf('\n');

			assertThat(frame)
				.endsWith("] one two three four\n")
				.doesNotContain("\r");
			assertThat(lineBreakIndex)
				.isEqualTo(frame.length() - 1);
		}

		@Test
		void test_placeholderInValueIsNotReplaced() {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "{message}");
			final var application = new LogApplication("App", "{proc_id}", 123);
			final var category = new LogCategory("Cat");
			final var messageType = "123e4567e89b12d3a456426614174000";
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var sd = new LogStructuredData(source, application, category, "user", messageType);
			final var entry = new LogEntry(LogLevel.INFO, datetime, source, application, sd, "hello", messageType);
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:22:33+02:00 {message} {proc_id} 123 123e4567e89b12d3a456426614174000 ")
				.endsWith("] hello\n");
		}

		@Test
		void test_emptyMessageIsSentWithoutSpace() {

			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, "QLSM-test", "");
			final var frame = entry.toString();

			assertThat(frame)
				.endsWith("client_agent=\"\"]\n");
		}

		@Test
		void test_messageTypeHasAtMost32Characters() {

			final var messageType = LogEntry.toMessageType("user login ąę 0123456789012345678901234567890");
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var entry = newLogEntry(datetime, messageType, "hello");
			final var frame = entry.toString();
			final var headerMessageType = frame.split(" ")[5];

			assertThat(headerMessageType)
				.isEqualTo("user_login____012345678901234567");
		}
	}

	@Nested
	class HeaderFields {

		@Test
		void test_spaceInProcessNameIsReplaced() {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "Web Content", 123);
			final var category = new LogCategory("Cat");
			final var messageType = "123e4567e89b12d3a456426614174000";
			final var datetime = OffsetDateTime.of(2025, 7, 1, 11, 22, 33, 0, ZoneOffset.ofHours(2));
			final var sd = new LogStructuredData(source, application, category, "user", messageType);
			final var entry = new LogEntry(LogLevel.INFO, datetime, source, application, sd, "hello", messageType);
			final var frame = entry.toString();

			assertThat(frame)
				.startsWith("<14>1 2025-07-01T11:22:33+02:00 host Web_Content 123 123e4567e89b12d3a456426614174000 [qulog@event ");
		}

		@Test
		void test_nonAsciiCharactersAreReplaced() {

			final var field = LogEntry.toHeaderField("zażółć", LogEntry.MAX_HOSTNAME_LENGTH);

			assertThat(field)
				.isEqualTo("za____");
		}

		@Test
		void test_tooLongValueIsCut() {

			final var value = "a".repeat(60);
			final var field = LogEntry.toHeaderField(value, LogEntry.MAX_APP_NAME_LENGTH);

			assertThat(field)
				.hasSize(48);
		}

		@Test
		void test_emptyValueIsReplacedWithNilValue() {

			final var field = LogEntry.toHeaderField("", LogEntry.MAX_HOSTNAME_LENGTH);

			assertThat(field)
				.isEqualTo("-");
		}
	}

	@Nested
	class StructuredDataFormat {

		/**
		 * Create the structured data with fixed test values, except the user and category name.
		 */
		LogStructuredData newStructuredData(final String user, final String categoryName) {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "proc", 123);
			final var category = new LogCategory(categoryName);
			final var messageType = "QLSM-test";

			return new LogStructuredData(source, application, category, user, messageType);
		}

		@Test
		void test_specialCharactersInValuesAreEscaped() {

			final var sd = newStructuredData("a\"b\\c]d", "Cat");
			final var text = sd.toString();

			assertThat(text)
				.contains("user=\"a\\\"b\\\\c\\]d\"")
				.endsWith("client_agent=\"\"]");
		}

		@Test
		void test_placeholderInValueIsNotReplaced() {

			final var sd = newStructuredData("{hostname}", "Cat");
			final var text = sd.toString();

			assertThat(text)
				.contains("user=\"{hostname}\"")
				.contains("computer=\"host\"");
		}
	}

	@Nested
	class MainCommand {

		@Test
		void test_mainCommandWithoutSubcommandPrintsError() {

			// Nothing listens on port 1, so the error would be different if the command tried
			// to connect to the Log Receiver.

			final var result = execute("-s", "Test", "-h", "127.0.0.1", "-p", "1");

			assertThat(result.exitCode())
				.isEqualTo(2);
			assertThat(result.err())
				.startsWith("Missing required subcommand")
				.contains("Usage: qulog ")
				.doesNotContain("Initialization failed");
			assertThat(result.out())
				.isEmpty();
		}

		/**
		 * The 192.0.2.1 address is from TEST-NET-1 (RFC 5737), which is never routed, so the
		 * connection cannot be opened. Without the connect timeout the system waits about 2
		 * minutes, so the JUnit timeout stops the test.
		 */
		@Test
		@Timeout(15)
		void test_initFailsQuicklyWhenLogReceiverIsNotReachable() {

			final var result = execute(
				"test",
				"-s", "Test",
				"-h", "192.0.2.1",
				"-a", "App",
				"-n", "proc",
				"-c", "Cat",
				"hello");

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("Initialization failed");
		}

		@Test
		@Timeout(30)
		void test_journalWaitsForLogReceiverOnStart() throws Exception {

			final var port = LogReceiver.freePort();
			final var receiver = new AtomicReference<LogReceiver>();

			// The Log Receiver is not available when the journal command starts, and starts later.

			final var starter = new Thread(() -> {
				try {
					Thread.sleep(1500);
					receiver.set(new LogReceiver(port, false));
				} catch (Exception e) {
					throw new RuntimeException(e);
				}
			});
			starter.start();

			final var rulesFile = Files.createTempFile("rules", ".js");
			Files.writeString(rulesFile, "function filter() { return {}; }");

			final var stdin = """
				{"MESSAGE":"sent after start"}
				""";

			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(port),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			starter.join();
			receiver.get().close();
			Files.delete(rulesFile);

			final var frames = receiver.get().frames();

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.err())
				.contains("Log Receiver is not available, waiting until it is back")
				.contains("Log Receiver is available again");
			assertThat(frames)
				.hasSize(1);
			assertThat(frames.get(0))
				.endsWith("] sent after start\n");
		}

		@Test
		@Timeout(15)
		void test_journalDoesNotWaitWhenMacAddressCannotBeDetected() throws Exception {

			final var receiver = new LogReceiver();
			final var rulesFile = Files.createTempFile("rules", ".js");
			Files.writeString(rulesFile, "function filter() { return {}; }");

			final var result = executeWithStdin("",
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(receiver.port()),
				"-r", rulesFile.toString());

			receiver.close();
			Files.delete(rulesFile);

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("Cannot detect MAC address");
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
	class RulesSandbox {

		@TempDir
		Path tempDir;

		/**
		 * Create the rules from the given script with the 'filter' function body.
		 */
		Rules newRules(final String filterBody) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { " + filterBody + " }");

			return new Rules(rulesFile);
		}

		@Test
		void test_rulesCanReadJournalEntry() throws Exception {

			final var json = json("MESSAGE", "hello", "TAG", List.of("a", "b"));

			try (final var rules = newRules("return { m: $LOG.MESSAGE + ' ' + $LOG.TAG[1] };")) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("hello b");
			}
		}

		@Test
		void test_rulesCannotUseJavaClasses() throws Exception {

			final var json = json("MESSAGE", "hello");

			try (final var rules = newRules("Java.type('java.lang.Runtime').getRuntime().exec('id'); return {};")) {

				final var thrown = catchThrowable(() -> rules.filter(json));

				assertThat(thrown)
					.isInstanceOf(RhinoException.class)
					.hasMessageContaining("\"Java\" is not defined");
			}
		}

		@Test
		void test_rulesCannotCallJavaMethodsOfJournalEntry() throws Exception {

			final var json = json("MESSAGE", "hello");

			try (final var rules = newRules("return { m: $LOG.getClass().getName() };")) {

				final var thrown = catchThrowable(() -> rules.filter(json));

				assertThat(thrown)
					.isInstanceOf(RhinoException.class);
			}
		}

		@Test
		void test_rulesCannotReadFiles() throws Exception {

			final var json = json("MESSAGE", "hello");
			final var otherFile = tempDir.resolve("other.js");

			Files.writeString(otherFile, "var other = 1;");

			try (final var rules = newRules("load('" + otherFile + "'); return {};")) {

				final var thrown = catchThrowable(() -> rules.filter(json));

				assertThat(thrown)
					.isInstanceOf(RhinoException.class);
			}
		}
	}

	@Nested
	class RulesJournalEntry {

		@TempDir
		Path tempDir;

		Rules newRules(final String filterBody) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { " + filterBody + " }");

			return new Rules(rulesFile);
		}

		@Test
		void test_nestedMapIsJsObject() throws Exception {

			final var json = json("MESSAGE", "hello", "META", json("UNIT", "ssh.service"));

			final var filterBody = """
				return { m: $LOG.META.UNIT + ' ' + typeof $LOG.META };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("ssh.service object");
			}
		}

		@Test
		void test_sameFieldReturnsSameValue() throws Exception {

			final var json = json("META", json("UNIT", "ssh.service"), "TAG", List.of("a"));

			final var filterBody = """
				const sameMeta = $LOG.META === $LOG.META;
				const sameTag = $LOG.TAG === $LOG.TAG;
				return { m: sameMeta + ' ' + sameTag };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("true true");
			}
		}

		@Test
		void test_missingFieldIsUndefined() throws Exception {

			final var json = json("MESSAGE", "hello");

			final var filterBody = """
				const otherType = typeof $LOG.OTHER;
				const hasOther = 'OTHER' in $LOG;
				const hasMessage = 'MESSAGE' in $LOG;
				return { m: otherType + ' ' + hasOther + ' ' + hasMessage };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("undefined false true");
			}
		}

		@Test
		void test_keysContainAllFields() throws Exception {

			final var json = json("MESSAGE", "hello", "PRIORITY", "6", "TAG", List.of("a"));

			final var filterBody = """
				$LOG.MESSAGE;
				return { m: Object.keys($LOG).join(',') };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("MESSAGE,PRIORITY,TAG");
			}
		}

		@Test
		void test_entryCanBeConvertedToJson() throws Exception {

			final var json = json("MESSAGE", "hello", "TAG", List.of("a", "b"));

			final var filterBody = """
				return { m: JSON.stringify($LOG) };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("{\"MESSAGE\":\"hello\",\"TAG\":[\"a\",\"b\"]}");
			}
		}

		@Test
		void test_rulesCanChangeAndDeleteFields() throws Exception {

			final var json = json("MESSAGE", "hello", "PRIORITY", "6", "TAG", List.of("a"));

			final var filterBody = """
				$LOG.MESSAGE = 'changed';
				$LOG.NEW = 'new';
				delete $LOG.TAG;
				delete $LOG.PRIORITY;
				const hasTag = 'TAG' in $LOG;
				const keys = Object.keys($LOG).join(',');
				return { m: $LOG.MESSAGE + ' ' + hasTag + ' ' + keys };
				""";

			try (final var rules = newRules(filterBody)) {

				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(message)
					.isEqualTo("changed false MESSAGE,NEW");
			}
		}

		@Test
		void test_rulesDoNotChangeJournalEntry() throws Exception {

			final var json = json("MESSAGE", "hello", "TAG", List.of("a"));

			final var filterBody = """
				$LOG.MESSAGE = 'changed';
				delete $LOG.TAG;
				return {};
				""";

			try (final var rules = newRules(filterBody)) {

				rules.filter(json);

				assertThat(json)
					.containsEntry("MESSAGE", "hello")
					.containsEntry("TAG", List.of("a"));
			}
		}
	}

	@Nested
	class RulesContext {

		@TempDir
		Path tempDir;

		Rules newRules() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { return { m: $LOG.MESSAGE }; }");

			return new Rules(rulesFile);
		}

		@Test
		void test_contextIsExitedWhenRulesAreClosed() throws Exception {

			try (final var rules = newRules()) {
				rules.filter(json("MESSAGE", "hello"));
			}

			final var context = Context.getCurrentContext();

			assertThat(context)
				.isNull();
		}

		@Test
		void test_contextIsExitedWhenRulesFileIsInvalid() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter( {");

			final var thrown = catchThrowable(() -> new Rules(rulesFile));
			final var context = Context.getCurrentContext();

			assertThat(thrown)
				.isInstanceOf(RhinoException.class);
			assertThat(context)
				.isNull();
		}

		@Test
		void test_twoRulesCanBeUsedInSameThread() throws Exception {

			try (final var first = newRules(); final var second = newRules()) {

				final var firstResult = first.filter(json("MESSAGE", "first"));
				final var secondResult = second.filter(json("MESSAGE", "second"));
				final var firstMessage = firstResult.getString("m").orElseThrow();
				final var secondMessage = secondResult.getString("m").orElseThrow();

				assertThat(firstMessage)
					.isEqualTo("first");
				assertThat(secondMessage)
					.isEqualTo("second");
			}

			final var context = Context.getCurrentContext();

			assertThat(context)
				.isNull();
		}

		@Test
		void test_rulesCannotBeUsedInOtherThread() throws Exception {

			final var json = json("MESSAGE", "hello");
			final var thrown = new AtomicReference<Throwable>();

			try (final var rules = newRules()) {

				final var thread = new Thread(() -> {
					final var error = catchThrowable(() -> rules.filter(json));
					thrown.set(error);
				});

				thread.start();
				thread.join();
			}

			assertThat(thrown.get())
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("only in the thread which created them");
		}
	}

	@Nested
	class RulesReload {

		static final String RULES_A = "function filter() { return { m: 'a' }; }";
		static final String RULES_B = "function filter() { return { m: 'b' }; }";

		@TempDir
		Path tempDir;

		/**
		 * Write the rules file with the modification time one minute later than before, so the
		 * change is visible also on file systems with low time resolution.
		 */
		void rewrite(final Path file, final String rules) throws IOException {

			final var modified = Files.getLastModifiedTime(file).toInstant().plusSeconds(60);

			Files.writeString(file, rules);
			Files.setLastModifiedTime(file, FileTime.from(modified));
		}

		@Test
		void test_rulesAreReloadedAfterCheckInterval() throws Exception {

			final var file = tempDir.resolve("rules.js");
			final var json = json("MESSAGE", "hello");

			Files.writeString(file, RULES_A);

			try (final var rules = new Rules(file, Duration.ofMillis(100))) {

				rewrite(file, RULES_B);
				Thread.sleep(200);

				final var reloaded = rules.reloadIfModified();
				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(reloaded)
					.isTrue();
				assertThat(message)
					.isEqualTo("b");
			}
		}

		@Test
		void test_rulesAreNotCheckedBeforeCheckInterval() throws Exception {

			final var file = tempDir.resolve("rules.js");
			final var json = json("MESSAGE", "hello");

			Files.writeString(file, RULES_A);

			try (final var rules = new Rules(file, Duration.ofHours(1))) {

				rewrite(file, RULES_B);

				final var reloaded = rules.reloadIfModified();
				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(reloaded)
					.isFalse();
				assertThat(message)
					.isEqualTo("a");
			}
		}

		@Test
		void test_previousRulesAreUsedWhenReloadFails() throws Exception {

			final var file = tempDir.resolve("rules.js");
			final var json = json("MESSAGE", "hello");

			Files.writeString(file, RULES_A);

			try (final var rules = new Rules(file, Duration.ZERO)) {

				rewrite(file, "var other = 1;");

				final var thrown = catchThrowable(rules::reloadIfModified);
				final var reloadedAgain = rules.reloadIfModified();
				final var result = rules.filter(json);
				final var message = result.getString("m").orElseThrow();

				assertThat(thrown)
					.isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("has no 'filter' function");
				assertThat(reloadedAgain)
					.isFalse();
				assertThat(message)
					.isEqualTo("a");
			}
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
				final var application = result.getString("application").orElseThrow();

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
				final var message = result.getString("message").orElseThrow();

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
				final var application = result.getString("application").orElseThrow();
				final var hasMessage = result.hasMember("message");

				assertThat(application)
					.isEqualTo("Sudo");
				assertThat(hasMessage)
					.isFalse();
			}
		}

		@Test
		void test_dockerUpdateSuccessIsSentAsInfo() throws Exception {

			final var json = json(
				"SYSLOG_IDENTIFIER", "docker-update",
				"MESSAGE", "Docker update succeeded: engine 29.10.2 (no update), compose 5.8.1 (no update)");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);
				final var application = result.getString("application").orElseThrow();
				final var level = result.getString("level").orElseThrow();

				assertThat(application)
					.isEqualTo("Docker Update");
				assertThat(level)
					.isEqualTo("info");
			}
		}

		@Test
		void test_dockerUpdateFailureIsSentAsError() throws Exception {

			final var json = json(
				"SYSLOG_IDENTIFIER", "docker-update",
				"MESSAGE", "Docker update failed at line 394, exit code 127, command: \"ENGINE_CURRENT=$(engine_current)\"");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);
				final var application = result.getString("application").orElseThrow();
				final var level = result.getString("level").orElseThrow();

				assertThat(application)
					.isEqualTo("Docker Update");
				assertThat(level)
					.isEqualTo("error");
			}
		}

		@Test
		void test_dockerUpdateStepMessageIsIgnored() throws Exception {

			final var json = json(
				"SYSLOG_IDENTIFIER", "docker-update",
				"MESSAGE", "engine: updating 28.5.1 -> 29.10.2");

			try (final var rules = new Rules(RULES_FILE)) {

				final var result = rules.filter(json);

				assertThat(result.isNull())
					.isTrue();
			}
		}
	}

	@Nested
	class JournalEntryParsing {

		@TempDir
		Path tempDir;

		@Test
		void test_byteArrayValueIsDecodedToText() {

			final var json = qulog.journal.parse("""
				{
				  "MESSAGE": [104, 101, 108, 108, 111],
				  "_PID": "1"
				}""");
			final var message = json.get("MESSAGE");

			assertThat(message)
				.isEqualTo("hello");
		}

		@Test
		void test_invalidUtf8BytesAreReplaced() {

			final var json = qulog.journal.parse("""
				{
				  "MESSAGE": [104, 105, 255]
				}""");
			final var message = json.get("MESSAGE");

			assertThat(message)
				.isEqualTo("hi\uFFFD");
		}

		@Test
		void test_textArrayValueIsNotChanged() {

			final var json = qulog.journal.parse("""
				{
				  "MESSAGE": "hello",
				  "TAG": ["a", "b"]
				}""");
			final var tag = json.get("TAG");

			assertThat(tag)
				.isEqualTo(List.of("a", "b"));
		}

		@Test
		void test_allJsonValueTypesAreParsed() {

			final var json = qulog.journal.parse("""
				{
				  "TEXT": "hello",
				  "INT": 42,
				  "FLOAT": 1.5,
				  "TRUE": true,
				  "FALSE": false,
				  "NULL": null,
				  "OBJECT": { "A": "b" },
				  "EMPTY": []
				}""");

			assertThat(json)
				.containsExactly(
					entry("TEXT", "hello"),
					entry("INT", 42),
					entry("FLOAT", 1.5),
					entry("TRUE", true),
					entry("FALSE", false),
					entry("NULL", null),
					entry("OBJECT", Map.of("A", "b")),
					entry("EMPTY", List.of()));
		}

		@Test
		void test_invalidJsonIsSkipped() {

			final var json = qulog.journal.parse("{\"MESSAGE\": \"hello\"");

			assertThat(json)
				.isNull();
		}

		@Test
		void test_jsonWhichIsNotObjectIsSkipped() {

			final var json = qulog.journal.parse("[\"hello\"]");

			assertThat(json)
				.isNull();
		}

		@Test
		void test_jsonWithDataAfterObjectIsSkipped() {

			final var json = qulog.journal.parse("{\"MESSAGE\": \"hello\"} {}");

			assertThat(json)
				.isNull();
		}

		@Test
		void test_rulesGetDecodedMessage() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, """
				function filter() {
				  return $LOG.MESSAGE.startsWith('hello') ? { application: 'App' } : null;
				}
				""");

			final var json = qulog.journal.parse("""
				{
				  "MESSAGE": [104, 101, 108, 108, 111]
				}""");

			try (final var rules = new Rules(rulesFile)) {

				final var result = rules.filter(json);
				final var application = result.getString("application").orElseThrow();

				assertThat(application)
					.isEqualTo("App");
			}
		}
	}

	@Nested
	class JournalCommand {

		@TempDir
		Path tempDir;

		@Test
		void test_errorInOneEntryDoesNotStopProcessing() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, """
				function filter() {
				  if ($LOG.MESSAGE == 'second') {
				    throw new Error('rule failed');
				  }
				  return { application: 'App' };
				}
				""");

			final var stdin = """
				{"MESSAGE":"first","_PID":"1"}
				{"MESSAGE":"second","_PID":"2"}
				{"MESSAGE":"third","_PID":"3"}
				""";

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			receiver.close();

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.err())
				.contains("Failed to process journal entry")
				.contains("rule failed");
			final var frames = receiver.frames();

			final var eventType = frames.get(1).split(" ")[5];

			assertThat(frames)
				.hasSize(3);
			assertThat(frames.get(0))
				.endsWith("] first\n");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_ENTRY_FAILED);
			assertThat(frames.get(2))
				.endsWith("] third\n");
		}

		/**
		 * Send one journal entry with the journal command and the given extra options.
		 *
		 * @return The result of the journal command.
		 */
		Result sendOneEntry(final String... options) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { return { application: 'App' }; }");

			final var receiver = new LogReceiver();
			final var args = new ArrayList<String>(List.of(
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(receiver.port()),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString()));

			args.addAll(List.of(options));

			final var stdin = """
				{"MESSAGE":"hello"}
				""";

			final var result = executeWithStdin(stdin, args.toArray(String[]::new));

			receiver.close();

			return result;
		}

		@Test
		void test_payloadIsLoggedInVerboseMode() throws Exception {

			final var result = sendOneEntry("-v");

			assertThat(result.out())
				.contains("Sending syslog payload: <14>1 ")
				.contains("] hello");
		}

		@Test
		void test_payloadIsNotLoggedWithoutVerboseMode() throws Exception {

			final var result = sendOneEntry();

			assertThat(result.out())
				.doesNotContain("Sending syslog payload");
		}

		@Test
		void test_allEntriesAreSentInOneConnection() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, """
				function filter() {
				  return { application: 'App' };
				}
				""");

			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"third"}
				""";

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			receiver.close();

			assertThat(result.exitCode())
				.isZero();
			assertThat(receiver.frames())
				.hasSize(3);
			assertThat(receiver.connectionsWithFrames())
				.isEqualTo(1);
		}

		/**
		 * Run the journal command with the cursor file and the given rules and entries.
		 *
		 * @return The received syslog frames.
		 */
		List<String> runJournalWithCursorFile(final String rules, final String stdin, final Path cursorFile) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, rules);

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--cursor-file", cursorFile.toString());

			receiver.close();

			assertThat(result.exitCode())
				.isZero();

			return receiver.frames();
		}

		@Test
		void test_cursorOfLastEntryIsSaved() throws Exception {

			final var cursorFile = tempDir.resolve("journal.cursor");
			final var stdin = """
				{"MESSAGE":"first","__CURSOR":"s=1"}
				{"MESSAGE":"second","__CURSOR":"s=2"}
				""";

			final var frames = runJournalWithCursorFile("function filter() { return {}; }", stdin, cursorFile);
			final var cursor = Files.readString(cursorFile);

			assertThat(frames)
				.hasSize(2);
			assertThat(cursor)
				.isEqualTo("s=2");
		}

		@Test
		void test_cursorIsSavedWhenEntryDoesNotMatchRules() throws Exception {

			final var cursorFile = tempDir.resolve("journal.cursor");
			final var stdin = """
				{"MESSAGE":"first","__CURSOR":"s=1"}
				""";

			final var frames = runJournalWithCursorFile("function filter() { return null; }", stdin, cursorFile);
			final var cursor = Files.readString(cursorFile);

			assertThat(frames)
				.isEmpty();
			assertThat(cursor)
				.isEqualTo("s=1");
		}

		@Test
		void test_cursorFileIsNotCreatedWithoutCursor() throws Exception {

			final var cursorFile = tempDir.resolve("journal.cursor");
			final var stdin = """
				{"MESSAGE":"first"}
				""";

			runJournalWithCursorFile("function filter() { return {}; }", stdin, cursorFile);

			assertThat(cursorFile)
				.doesNotExist();
		}
	}

	@Nested
	class JournalDryRun {

		@TempDir
		Path tempDir;

		/**
		 * Run the journal command in the dry run with the given journal entries and options.
		 *
		 * @return The result of the journal command.
		 */
		Result dryRun(final String stdin, final int port, final String... options) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, """
				function filter() {
				  return $LOG.MESSAGE == 'skipped' ? null : { application: 'App' };
				}
				""");

			final var args = new ArrayList<String>(List.of(
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(port),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--dry-run"));

			args.addAll(List.of(options));

			final var result = executeWithStdin(stdin, args.toArray(String[]::new));

			return result;
		}

		@Test
		void test_framesArePrintedAndNotSent() throws Exception {

			final var stdin = """
				{"MESSAGE":"first","_PID":"1"}
				{"MESSAGE":"skipped","_PID":"2"}
				{"MESSAGE":"third","_PID":"3"}
				""";

			final var receiver = new LogReceiver();
			final var result = dryRun(stdin, receiver.port());

			receiver.close();

			final var lines = result.out().lines().toList();
			final var frames = receiver.frames();

			assertThat(result.exitCode())
				.isZero();
			assertThat(lines)
				.hasSize(2);
			assertThat(lines.get(0))
				.startsWith("<")
				.endsWith("] first");
			assertThat(lines.get(1))
				.endsWith("] third");
			assertThat(frames)
				.isEmpty();
		}

		@Test
		void test_logReceiverDoesNotHaveToBeAvailable() throws Exception {

			final var stdin = """
				{"MESSAGE":"hello"}
				""";

			final var port = LogReceiver.freePort();
			final var result = dryRun(stdin, port);

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.out())
				.endsWith("] hello\n");
			assertThat(result.err())
				.isEmpty();
		}

		@Test
		void test_cursorFileIsNotChanged() throws Exception {

			final var stdin = """
				{"MESSAGE":"hello","__CURSOR":"s=abc;i=1"}
				""";

			final var cursorFile = tempDir.resolve("journal.cursor");
			final var port = LogReceiver.freePort();
			final var result = dryRun(stdin, port, "--cursor-file", cursorFile.toString());

			assertThat(result.exitCode())
				.isZero();
			assertThat(cursorFile)
				.doesNotExist();
		}
	}

	@Nested
	class JournalCursorFile {

		static final Duration LONG_SAVE_INTERVAL = Duration.ofHours(1);

		@TempDir
		Path tempDir;

		@Test
		void test_cursorIsSavedAtMostOncePerSaveInterval() throws Exception {

			final var file = tempDir.resolve("journal.cursor");

			try (final var cursor = new JournalCursor(file, LONG_SAVE_INTERVAL)) {

				cursor.update("s=1");
				cursor.update("s=2");

				final var saved = Files.readString(file);

				assertThat(saved)
					.isEqualTo("s=1");
			}
		}

		@Test
		void test_lastCursorIsSavedOnClose() throws Exception {

			final var file = tempDir.resolve("journal.cursor");

			try (final var cursor = new JournalCursor(file, LONG_SAVE_INTERVAL)) {
				cursor.update("s=1");
				cursor.update("s=2");
			}

			final var saved = Files.readString(file);

			assertThat(saved)
				.isEqualTo("s=2");
		}

		@Test
		void test_cursorIsSavedAgainAfterSaveInterval() throws Exception {

			final var file = tempDir.resolve("journal.cursor");

			try (final var cursor = new JournalCursor(file, Duration.ofMillis(100))) {

				cursor.update("s=1");
				Thread.sleep(200);
				cursor.update("s=2");

				final var saved = Files.readString(file);

				assertThat(saved)
					.isEqualTo("s=2");
			}
		}
	}

	@Nested
	class ReceiverConnection {

		/**
		 * Create a log entry with fixed test values, except the message.
		 */
		LogEntry newLogEntry(final String message) {

			final var source = new LogSource("Test", "10.0.0.1", "AA:BB:CC:DD:EE:FF", "host");
			final var application = new LogApplication("App", "proc", 123);
			final var category = new LogCategory("Cat");
			final var messageType = "QLSM-test";
			final var datetime = qulog.getEventDateTime();
			final var sd = new LogStructuredData(source, application, category, "user", messageType);

			return new LogEntry(LogLevel.INFO, datetime, source, application, sd, message, messageType);
		}

		/**
		 * Wait until the receiver closed the given number of connections, at most 5 seconds.
		 */
		void waitForClosedConnections(final LogReceiver receiver, final int count) throws InterruptedException {

			final var deadline = System.currentTimeMillis() + 5000;

			while (receiver.closedConnections() < count && System.currentTimeMillis() < deadline) {
				Thread.sleep(10);
			}
		}

		@Test
		void test_newConnectionIsOpenedWhenReceiverClosedConnection() throws Exception {

			final var receiver = new LogReceiver(true);

			try (final var connection = new LogReceiverConnection(receiver.address())) {

				connection.send(newLogEntry("first"));
				waitForClosedConnections(receiver, 1);
				connection.send(newLogEntry("second"));
			}

			receiver.close();

			final var frames = receiver.frames();

			assertThat(frames)
				.hasSize(2);
			assertThat(frames.get(1))
				.endsWith("] second\n");
			assertThat(receiver.connectionsWithFrames())
				.isEqualTo(2);
		}

		@Test
		void test_newConnectionIsOpenedAfterIdleTimeout() throws Exception {

			final var receiver = new LogReceiver();
			final var idleTimeout = Duration.ofMillis(100);

			try (final var connection = new LogReceiverConnection(receiver.address(), idleTimeout)) {

				connection.send(newLogEntry("first"));
				Thread.sleep(200);
				connection.send(newLogEntry("second"));
			}

			receiver.close();

			assertThat(receiver.frames())
				.hasSize(2);
			assertThat(receiver.connectionsWithFrames())
				.isEqualTo(2);
		}

		@Test
		void test_sameConnectionIsUsedBeforeIdleTimeout() throws Exception {

			final var receiver = new LogReceiver();

			try (final var connection = new LogReceiverConnection(receiver.address())) {

				connection.send(newLogEntry("first"));
				connection.send(newLogEntry("second"));
				connection.send(newLogEntry("third"));
			}

			receiver.close();

			assertThat(receiver.frames())
				.hasSize(3);
			assertThat(receiver.connectionsWithFrames())
				.isEqualTo(1);
		}

		@Test
		@Timeout(30)
		void test_entryIsDeliveredWhenLogReceiverIsBack() throws Exception {

			final var port = LogReceiver.freePort();
			final var address = new InetSocketAddress(getLoopbackAddress(), port);
			final var receiver = new AtomicReference<LogReceiver>();
			final var firstFailures = new AtomicInteger();

			// The Log Receiver is not available at the first attempts, and starts after a while.

			final var starter = new Thread(() -> {
				try {
					Thread.sleep(1500);
					receiver.set(new LogReceiver(port, false));
				} catch (Exception e) {
					throw new RuntimeException(e);
				}
			});
			starter.start();

			final int failures;

			try (final var connection = new LogReceiverConnection(address)) {
				failures = connection.sendUntilDelivered(newLogEntry("delivered later"), e -> firstFailures.incrementAndGet());
			}

			starter.join();
			receiver.get().close();

			final var frames = receiver.get().frames();

			assertThat(failures)
				.isPositive();
			assertThat(firstFailures.get())
				.isEqualTo(1);
			assertThat(frames)
				.hasSize(1);
			assertThat(frames.get(0))
				.endsWith("] delivered later\n");
		}

		@Test
		void test_entryIsDeliveredAtOnceWhenLogReceiverIsAvailable() throws Exception {

			final var receiver = new LogReceiver();
			final var firstFailures = new AtomicInteger();
			final int failures;

			try (final var connection = new LogReceiverConnection(receiver.address())) {
				failures = connection.sendUntilDelivered(newLogEntry("delivered"), e -> firstFailures.incrementAndGet());
			}

			receiver.close();

			assertThat(failures)
				.isZero();
			assertThat(firstFailures.get())
				.isZero();
			assertThat(receiver.frames())
				.hasSize(1);
		}
	}

	@Nested
	class MacAddress {

		/**
		 * Send a test entry to the local Log Receiver. The loopback interface has no MAC address,
		 * so the MAC detection fails when the --mac option is not used.
		 */
		Result sendTestEntry(final LogReceiver receiver, final String... macOption) {

			final var port = Integer.toString(receiver.port());
			final var args = new ArrayList<String>(List.of(
				"test",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"-a", "App",
				"-n", "proc",
				"-c", "Cat"));

			args.addAll(List.of(macOption));
			args.add("hello");

			return execute(args.toArray(String[]::new));
		}

		@Test
		void test_macAddressDetectionErrorSuggestsMacOption() throws Exception {

			final var receiver = new LogReceiver();
			final var result = sendTestEntry(receiver);

			receiver.close();

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("Cannot detect MAC address")
				.contains("127.0.0.1")
				.contains("--mac")
				.doesNotContain("NullPointerException");
			assertThat(receiver.frames())
				.isEmpty();
		}

		@Test
		void test_macOptionIsUsedInsteadOfDetection() throws Exception {

			final var receiver = new LogReceiver();
			final var result = sendTestEntry(receiver, "--mac", "AA:BB:CC:DD:EE:FF");

			receiver.close();

			final var frames = receiver.frames();

			assertThat(result.exitCode())
				.isZero();
			assertThat(frames)
				.hasSize(1);
			assertThat(frames.get(0))
				.contains("mac=\"aa:bb:cc:dd:ee:ff\"");
		}
	}

	@Nested
	class MessageType {

		@TempDir
		Path tempDir;

		/**
		 * Run the journal command with the given rules 'filter' function body and journal entries.
		 *
		 * @return The syslog frames received by the fake Log Receiver.
		 */
		List<String> sendWithRules(final String filterBody, final String stdin) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { " + filterBody + " }");

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			receiver.close();

			assertThat(result.exitCode())
				.isZero();

			final var frames = receiver.frames();

			return frames;
		}

		/**
		 * @return The MSGID header field of the syslog frame.
		 */
		String headerMessageType(final String frame) {
			return frame.split(" ")[5];
		}

		@Test
		void test_rulesCanGiveMessageType() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  messageType: 'user-login',
				};
				""";

			final var frames = sendWithRules(filterBody, "{\"MESSAGE\":\"hello\"}\n");
			final var frame = frames.get(0);
			final var messageType = headerMessageType(frame);

			assertThat(messageType)
				.isEqualTo("user-login");
			assertThat(frame)
				.contains("message_id=\"user-login\"");
		}

		@Test
		void test_messageTypeHasShortcuts() throws Exception {

			final var filterBody = """
				if ($LOG.MESSAGE == 'first') {
				  return {
				    application: 'App',
				    typ: 'first-type',
				  };
				}
				return {
				  application: 'App',
				  t: 'second-type',
				};
				""";

			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				""";

			final var frames = sendWithRules(filterBody, stdin);
			final var first = headerMessageType(frames.get(0));
			final var second = headerMessageType(frames.get(1));

			assertThat(first)
				.isEqualTo("first-type");
			assertThat(second)
				.isEqualTo("second-type");
		}

		@Test
		void test_messageTypeFromRulesIsMadeValid() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  messageType: ' user login ąę 0123456789012345678901234567890 ',
				};
				""";

			final var frames = sendWithRules(filterBody, "{\"MESSAGE\":\"hello\"}\n");
			final var messageType = headerMessageType(frames.get(0));

			assertThat(messageType)
				.isEqualTo("user_login____012345678901234567");
		}

		@Test
		void test_defaultMessageTypeIsStableForApplicationAndCategory() throws Exception {

			final var filterBody = """
				if ($LOG.MESSAGE == 'other') {
				  return {
				    application: 'App',
				    category: 'Other',
				  };
				}
				return {
				  application: 'App',
				  category: 'Cat',
				};
				""";

			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"other"}
				""";

			final var frames = sendWithRules(filterBody, stdin);
			final var first = headerMessageType(frames.get(0));
			final var second = headerMessageType(frames.get(1));
			final var other = headerMessageType(frames.get(2));

			assertThat(first)
				.startsWith("QLSM-")
				.hasSizeLessThanOrEqualTo(32)
				.isEqualTo(second)
				.isNotEqualTo(other);
		}

		@Test
		void test_emptyMessageTypeFromRulesUsesDefault() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  category: 'Cat',
				  messageType: '  ',
				};
				""";

			final var frames = sendWithRules(filterBody, "{\"MESSAGE\":\"hello\"}\n");
			final var application = new LogApplication("App", "proc");
			final var category = new LogCategory("Cat");
			final var expected = LogEntry.getDefaultMessageType(application, category);
			final var messageType = headerMessageType(frames.get(0));

			assertThat(messageType)
				.isEqualTo(expected);
		}

		@Test
		void test_testCommandSendsMessageTypeOption() throws Exception {

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = execute(
				"test",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-a", "App",
				"-n", "proc",
				"-c", "Cat",
				"--message-type", "backup-done",
				"hello");

			receiver.close();

			final var frames = receiver.frames();
			final var messageType = headerMessageType(frames.get(0));

			assertThat(result.exitCode())
				.isZero();
			assertThat(messageType)
				.isEqualTo("backup-done");
		}
	}

	/**
	 * Send journal entries through the journal command to a local fake Log Receiver, with the given
	 * rules 'filter' function body.
	 *
	 * @param dir the directory for the rules file
	 * @param filterBody the body of the rules 'filter' function
	 * @param stdin the journal entries, one per line
	 * @param options the extra options of the journal command
	 * @return The received syslog frames.
	 */
	static List<String> sendJournalEntries(final Path dir, final String filterBody, final String stdin, final String... options) throws Exception {

		final var rulesFile = dir.resolve("rules.js");
		Files.writeString(rulesFile, "function filter() { " + filterBody + " }");

		final var receiver = new LogReceiver();
		final var port = Integer.toString(receiver.port());
		final var args = new ArrayList<String>(List.of(
			"journal",
			"-s", "Test",
			"-h", "127.0.0.1",
			"-p", port,
			"--mac", "AA:BB:CC:DD:EE:FF",
			"-r", rulesFile.toString()));

		args.addAll(List.of(options));

		final var result = executeWithStdin(stdin, args.toArray(String[]::new));

		receiver.close();

		assertThat(result.exitCode())
			.isZero();

		final var frames = receiver.frames();

		return frames;
	}

	/**
	 * @param frame the syslog frame
	 * @param name the SD parameter name
	 * @return The value of the SD parameter in the syslog frame.
	 */
	static String sdParam(final String frame, final String name) {

		final var matcher = Pattern
			.compile(" " + name + "=\"([^\"]*)\"")
			.matcher(frame);

		assertThat(matcher.find())
			.isTrue();

		return matcher.group(1);
	}

	/**
	 * @param frame the syslog frame
	 * @return The message of the syslog frame, which is after the structured data.
	 */
	static String frameMessage(final String frame) {

		final var start = frame.indexOf("] ") + 2;
		final var message = frame
			.substring(start)
			.stripTrailing();

		return message;
	}

	@Nested
	class ApplicationOrder {

		@TempDir
		Path tempDir;

		@Test
		void test_applicationOptionHasPrecedenceOverRulesAndJournal() throws Exception {

			final var filterBody = """
				return {
				  application: 'Rules App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "SYSLOG_IDENTIFIER": "ident",\
				  "_COMM": "comm"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin, "--application", "Option App");
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("Option App");
		}

		@Test
		void test_rulesApplicationHasPrecedenceOverJournal() throws Exception {

			final var filterBody = """
				return {
				  application: 'Rules App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "SYSLOG_IDENTIFIER": "ident",\
				  "_COMM": "comm"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("Rules App");
		}

		@Test
		void test_syslogIdentifierIsUsedWhenRulesHaveNoApplication() throws Exception {

			final var filterBody = """
				return {
				  category: 'Cat',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "SYSLOG_IDENTIFIER": "ident",\
				  "_COMM": "comm"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("ident");
		}

		@Test
		void test_emptyRulesApplicationIsIgnored() throws Exception {

			final var filterBody = """
				return {
				  application: '  ',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "SYSLOG_IDENTIFIER": "ident"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("ident");
		}

		@Test
		void test_commIsUsedWhenThereIsNoSyslogIdentifier() throws Exception {

			final var filterBody = """
				return {
				  category: 'Cat',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_COMM": "comm"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("comm");
		}

		@Test
		void test_unknownIsUsedWhenThereIsNoOtherApplication() throws Exception {

			final var filterBody = """
				return {
				  category: 'Cat',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var application = sdParam(frames.get(0), "application");

			assertThat(application)
				.isEqualTo("Unknown");
		}

		@Test
		void test_applicationIdIsStableForApplicationName() throws Exception {

			final var filterBody = """
				if ($LOG.MESSAGE == 'other') {
				  return {
				    application: 'Other App',
				  };
				}
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"other"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var first = sdParam(frames.get(0), "application_id");
			final var second = sdParam(frames.get(1), "application_id");
			final var other = sdParam(frames.get(2), "application_id");

			assertThat(first)
				.startsWith("QLSA-")
				.hasSizeLessThanOrEqualTo(32)
				.isEqualTo(second)
				.isNotEqualTo(other);
		}
	}

	@Nested
	class CategoryOrder {

		@TempDir
		Path tempDir;

		@Test
		void test_categoryOptionHasPrecedenceOverRules() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  category: 'Rules Category',
				};
				""";

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin, "--category", "Option Category");
			final var category = sdParam(frames.get(0), "category");

			assertThat(category)
				.isEqualTo("Option Category");
		}

		@Test
		void test_rulesCategoryIsUsed() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  category: 'Rules Category',
				};
				""";

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var category = sdParam(frames.get(0), "category");

			assertThat(category)
				.isEqualTo("Rules Category");
		}

		@Test
		void test_generalEventsIsUsedWhenRulesHaveNoCategory() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var category = sdParam(frames.get(0), "category");

			assertThat(category)
				.isEqualTo("General Events");
		}

		@Test
		void test_emptyRulesCategoryIsIgnored() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  category: '  ',
				};
				""";

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var category = sdParam(frames.get(0), "category");

			assertThat(category)
				.isEqualTo("General Events");
		}

		@Test
		void test_categoryIdIsStableForCategoryName() throws Exception {

			final var filterBody = """
				if ($LOG.MESSAGE == 'other') {
				  return {
				    application: 'App',
				    category: 'Other Category',
				  };
				}
				return {
				  application: 'App',
				  category: 'Category',
				};
				""";

			final var stdin = """
				{"MESSAGE": "first"}
				{"MESSAGE": "second"}
				{"MESSAGE": "other"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var first = sdParam(frames.get(0), "category_id");
			final var second = sdParam(frames.get(1), "category_id");
			final var other = sdParam(frames.get(2), "category_id");

			assertThat(first)
				.startsWith("QLSC-")
				.hasSizeLessThanOrEqualTo(32)
				.isEqualTo(second)
				.isNotEqualTo(other);
		}
	}

	@Nested
	class UserOrder {

		@TempDir
		Path tempDir;

		@Test
		void test_userOptionHasPrecedenceOverRulesAndJournal() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  user: 'rules-user',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "USER_ID": "journal-user",\
				  "_UID": "0"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin, "--user", "option-user");
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("option-user");
		}

		@Test
		void test_rulesUserHasPrecedenceOverJournal() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  user: 'rules-user',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "USER_ID": "journal-user",\
				  "_UID": "0"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("rules-user");
		}

		@Test
		void test_userIdIsUsedWhenRulesHaveNoUser() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "USER_ID": "journal-user",\
				  "_UID": "0"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("journal-user");
		}

		@Test
		void test_emptyRulesUserIsIgnored() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  user: '  ',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "USER_ID": "journal-user"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("journal-user");
		}

		@Test
		void test_uidIsConvertedToUserNameWhenThereIsNoUserId() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": "0"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("root");
		}

		@Test
		void test_unknownIsUsedWhenUidIsBlank() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": "  "\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("unknown");
		}

		@Test
		void test_unknownIsUsedWhenUidIsNotNumber() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": "abc"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("unknown");
		}

		@Test
		void test_spacesAroundUidAreIgnored() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": " 0 "\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("root");
		}

		@Test
		void test_unknownIsUsedWhenUidIsTooLarge() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": "99999999999999999999"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("unknown");
		}

		@Test
		void test_unknownIsUsedWhenUidDoesNotExist() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "_UID": "2147480000"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("unknown");
		}

		@Test
		void test_unknownIsUsedWhenThereIsNoOtherUser() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var user = sdParam(frames.get(0), "user");

			assertThat(user)
				.isEqualTo("unknown");
		}
	}

	@Nested
	class MessageOrder {

		@TempDir
		Path tempDir;

		@Test
		void test_rulesMessageHasPrecedenceOverJournal() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  message: 'rules message',
				};
				""";

			final var stdin = """
				{"MESSAGE": "journal message"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var message = frameMessage(frames.get(0));

			assertThat(message)
				.isEqualTo("rules message");
		}

		@Test
		void test_journalMessageIsUsedWhenRulesHaveNoMessage() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE": "journal message"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var message = frameMessage(frames.get(0));

			assertThat(message)
				.isEqualTo("journal message");
		}

		@Test
		void test_emptyRulesMessageIsIgnored() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  message: '  ',
				};
				""";

			final var stdin = """
				{"MESSAGE": "journal message"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var message = frameMessage(frames.get(0));

			assertThat(message)
				.isEqualTo("journal message");
		}

		@Test
		void test_messagesAreTrimmed() throws Exception {

			final var filterBody = """
				if ($LOG.MESSAGE.includes('rules')) {
				  return {
				    application: 'App',
				    message: '  rules message  ',
				  };
				}
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE": "  journal message  "}
				{"MESSAGE": "rules"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var journalMessage = frameMessage(frames.get(0));
			final var rulesMessage = frameMessage(frames.get(1));

			assertThat(journalMessage)
				.isEqualTo("journal message");
			assertThat(rulesMessage)
				.isEqualTo("rules message");
		}

		@Test
		void test_blankMessageIsSentAsEmptyMessage() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				};
				""";

			final var stdin = """
				{"MESSAGE": ""}
				{"MESSAGE": "   "}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var emptyFrame = frames.get(0);
			final var blankFrame = frames.get(1);

			assertThat(emptyFrame)
				.endsWith("]\n");
			assertThat(blankFrame)
				.endsWith("]\n");
		}

		@Test
		void test_rulesMessageIsUsedForEmptyJournalMessage() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  message: 'rules message',
				};
				""";

			final var stdin = """
				{"MESSAGE": ""}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var message = frameMessage(frames.get(0));

			assertThat(message)
				.isEqualTo("rules message");
		}

		@Test
		void test_entryWithoutMessageIsSkipped() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  message: 'rules message',
				};
				""";

			final var stdin = """
				{"_PID": "1"}
				{"MESSAGE": null, "_PID": "2"}
				{"MESSAGE": "journal message", "_PID": "3"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var processId = frames.get(0).split(" ")[4];

			assertThat(frames)
				.hasSize(1);
			assertThat(processId)
				.isEqualTo("3");
		}
	}

	@Nested
	class RulesShortcuts {

		@TempDir
		Path tempDir;

		static final String ENTRY = """
			{"MESSAGE": "journal message", "PRIORITY": "6"}
			""";

		@Test
		void test_threeLetterShortcutsAreUsed() throws Exception {

			final var filterBody = """
				return {
				  app: 'Short App',
				  cat: 'Short Category',
				  msg: 'short message',
				  lvl: 'error',
				  usr: 'short-user',
				};
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var frame = frames.get(0);
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");
			final var message = frameMessage(frame);

			assertThat(frame)
				.startsWith("<11>1 ");
			assertThat(application)
				.isEqualTo("Short App");
			assertThat(category)
				.isEqualTo("Short Category");
			assertThat(user)
				.isEqualTo("short-user");
			assertThat(message)
				.isEqualTo("short message");
		}

		@Test
		void test_oneLetterShortcutsAreUsed() throws Exception {

			final var filterBody = """
				return {
				  a: 'Letter App',
				  c: 'Letter Category',
				  m: 'letter message',
				  l: 'warning',
				  u: 'letter-user',
				};
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var frame = frames.get(0);
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");
			final var message = frameMessage(frame);

			assertThat(frame)
				.startsWith("<12>1 ");
			assertThat(application)
				.isEqualTo("Letter App");
			assertThat(category)
				.isEqualTo("Letter Category");
			assertThat(user)
				.isEqualTo("letter-user");
			assertThat(message)
				.isEqualTo("letter message");
		}

		@Test
		void test_fullNamesHavePrecedenceOverShortcuts() throws Exception {

			final var filterBody = """
				return {
				  application: 'Full App',
				  app: 'Short App',
				  a: 'Letter App',
				  category: 'Full Category',
				  cat: 'Short Category',
				  c: 'Letter Category',
				  message: 'full message',
				  msg: 'short message',
				  m: 'letter message',
				  level: 'error',
				  lvl: 'warning',
				  l: 'info',
				  user: 'full-user',
				  usr: 'short-user',
				  u: 'letter-user',
				};
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var frame = frames.get(0);
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");
			final var message = frameMessage(frame);

			assertThat(frame)
				.startsWith("<11>1 ");
			assertThat(application)
				.isEqualTo("Full App");
			assertThat(category)
				.isEqualTo("Full Category");
			assertThat(user)
				.isEqualTo("full-user");
			assertThat(message)
				.isEqualTo("full message");
		}

		@Test
		void test_threeLetterShortcutsHavePrecedenceOverOneLetterShortcuts() throws Exception {

			final var filterBody = """
				return {
				  app: 'Short App',
				  a: 'Letter App',
				  cat: 'Short Category',
				  c: 'Letter Category',
				  msg: 'short message',
				  m: 'letter message',
				  lvl: 'error',
				  l: 'info',
				  usr: 'short-user',
				  u: 'letter-user',
				};
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var frame = frames.get(0);
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");
			final var message = frameMessage(frame);

			assertThat(frame)
				.startsWith("<11>1 ");
			assertThat(application)
				.isEqualTo("Short App");
			assertThat(category)
				.isEqualTo("Short Category");
			assertThat(user)
				.isEqualTo("short-user");
			assertThat(message)
				.isEqualTo("short message");
		}
	}

	@Nested
	class ConfigFile {

		@TempDir
		Path tempDir;

		/**
		 * Write the config file with the given content.
		 *
		 * @return The config file path.
		 */
		Path writeConfig(final String content) throws IOException {

			final var configFile = tempDir.resolve("qulog.cfg");

			Files.writeString(configFile, content);

			return configFile;
		}

		/**
		 * @return The default value of the option with the given long name, from the config file.
		 */
		String defaultValue(final Path configFile, final String optionName) {

			final var provider = new ConfigFileDefaultValueProvider(configFile.toString());
			final var option = OptionSpec
				.builder(optionName)
				.build();
			final var value = provider.defaultValue(option);

			return value;
		}

		/**
		 * Execute the journal command with the given config file. The qulog.config system property
		 * is used, because the QULOG_CONFIG environment variable cannot be set in tests.
		 *
		 * @return The result of the journal command.
		 */
		Result executeJournal(final Path configFile, final String stdin, final String... args) {

			System.setProperty("qulog.config", configFile.toString());

			try {
				return executeWithStdin(stdin, args);
			} finally {
				System.clearProperty("qulog.config");
			}
		}

		@Test
		void test_valueIsReadByLongOptionName() throws Exception {

			final var configFile = writeConfig("""
				host   = 192.0.2.10
				source =   My Box   \n
				""");

			final var host = defaultValue(configFile, "--host");
			final var source = defaultValue(configFile, "--source");

			assertThat(host)
				.isEqualTo("192.0.2.10");
			assertThat(source)
				.isEqualTo("My Box");
		}

		@Test
		void test_missingKeyHasNoValue() throws Exception {

			final var configFile = writeConfig("""
				host = 192.0.2.10
				""");

			final var port = defaultValue(configFile, "--port");

			assertThat(port)
				.isNull();
		}

		@Test
		void test_missingConfigFileHasNoValues() {

			final var configFile = tempDir.resolve("missing.cfg");
			final var host = defaultValue(configFile, "--host");

			assertThat(host)
				.isNull();
		}

		@Test
		void test_noConfigFileHasNoValues() {

			final var provider = new ConfigFileDefaultValueProvider(null);
			final var option = OptionSpec
				.builder("--host")
				.build();
			final var host = provider.defaultValue(option);

			assertThat(host)
				.isNull();
		}

		@Test
		void test_journalUsesOptionsFromConfigFile() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { return {}; }");

			final var receiver = new LogReceiver();
			final var configFile = writeConfig("""
				# comment line
				source      = Config Box
				host        = 127.0.0.1
				port        = %s
				mac         = AA:BB:CC:DD:EE:FF
				rules       = %s
				application = Config App
				category    = Config Category
				user        = config-user
				level       = warning
				""".formatted(receiver.port(), rulesFile));

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var result = executeJournal(configFile, stdin, "journal");

			receiver.close();

			final var frames = receiver.frames();
			final var frame = frames.get(0);
			final var source = sdParam(frame, "source");
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");

			assertThat(result.exitCode())
				.isZero();
			assertThat(frame)
				.startsWith("<12>1 ");
			assertThat(source)
				.isEqualTo("Config Box");
			assertThat(application)
				.isEqualTo("Config App");
			assertThat(category)
				.isEqualTo("Config Category");
			assertThat(user)
				.isEqualTo("config-user");
		}

		@Test
		void test_commandLineOptionHasPrecedenceOverConfigFile() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, "function filter() { return {}; }");

			final var receiver = new LogReceiver();
			final var configFile = writeConfig("""
				source      = Config Box
				host        = 127.0.0.1
				port        = %s
				mac         = AA:BB:CC:DD:EE:FF
				rules       = %s
				application = Config App
				""".formatted(receiver.port(), rulesFile));

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var result = executeJournal(configFile, stdin,
				"journal",
				"-s", "Option Box",
				"--application", "Option App");

			receiver.close();

			final var frames = receiver.frames();
			final var frame = frames.get(0);
			final var source = sdParam(frame, "source");
			final var application = sdParam(frame, "application");

			assertThat(result.exitCode())
				.isZero();
			assertThat(source)
				.isEqualTo("Option Box");
			assertThat(application)
				.isEqualTo("Option App");
		}
	}

	@Nested
	class RulesResultType {

		@TempDir
		Path tempDir;

		static final String ENTRY = """
			{"MESSAGE": "hello"}
			""";

		@Test
		void test_nullResultSkipsEntry() throws Exception {

			final var filterBody = """
				return null;
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);

			assertThat(frames)
				.isEmpty();
		}

		@Test
		void test_undefinedResultSkipsEntry() throws Exception {

			final var filterBody = """
				return undefined;
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);

			assertThat(frames)
				.isEmpty();
		}

		@Test
		void test_stringResultSkipsEntry() throws Exception {

			final var filterBody = """
				return 'text';
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var eventType = frames.get(0).split(" ")[5];

			assertThat(frames)
				.hasSize(1);
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_RESULT_INVALID);
		}

		@Test
		void test_numberResultSkipsEntry() throws Exception {

			final var filterBody = """
				return 42;
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var eventType = frames.get(0).split(" ")[5];

			assertThat(frames)
				.hasSize(1);
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_RESULT_INVALID);
		}

		@Test
		void test_booleanResultSkipsEntry() throws Exception {

			final var filterBody = """
				return true;
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var eventType = frames.get(0).split(" ")[5];

			assertThat(frames)
				.hasSize(1);
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_RESULT_INVALID);
		}

		@Test
		void test_missingReturnSkipsEntry() throws Exception {

			final var filterBody = """
				const application = 'App';
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);

			assertThat(frames)
				.isEmpty();
		}

		/**
		 * Run the journal command in the dry run with the given rules file content and one entry.
		 *
		 * @return The result of the journal command.
		 */
		Result journalWithRules(final String rules) throws IOException {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, rules);

			final var port = LogReceiver.freePort();
			final var result = executeWithStdin(ENTRY,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(port),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--dry-run");

			return result;
		}

		@Test
		void test_arrayResultSkipsEntryWithWarning() throws Exception {

			final var result = journalWithRules("function filter() { return ['a']; }");

			assertThat(result.err())
				.contains("Rules returned an array instead of object or null");
			assertThat(result.out())
				.startsWith("<12>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_RESULT_INVALID + " ");
		}

		@Test
		void test_functionResultSkipsEntryWithWarning() throws Exception {

			final var result = journalWithRules("function filter() { return function() {}; }");

			assertThat(result.err())
				.contains("Rules returned a function instead of object or null");
			assertThat(result.out())
				.startsWith("<12>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_RESULT_INVALID + " ");
		}

		@Test
		void test_stringObjectResultSkipsEntryWithWarning() throws Exception {

			final var result = journalWithRules("function filter() { return new String('x'); }");

			assertThat(result.err())
				.contains("Rules returned a String object instead of object or null");
			assertThat(result.out())
				.startsWith("<12>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_RESULT_INVALID + " ");
		}

		@Test
		void test_stringResultSkipsEntryWithWarning() throws Exception {

			final var result = journalWithRules("function filter() { return 'text'; }");

			assertThat(result.err())
				.contains("Rules returned a string instead of object or null");
			assertThat(result.out())
				.startsWith("<12>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_RESULT_INVALID + " ");
		}

		@Test
		void test_numberResultSkipsEntryWithWarning() throws Exception {

			final var result = journalWithRules("function filter() { return 42; }");

			assertThat(result.err())
				.contains("Rules returned a number instead of object or null");
			assertThat(result.out())
				.startsWith("<12>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_RESULT_INVALID + " ");
		}

		@Test
		void test_nullResultSkipsEntryWithoutWarning() throws Exception {

			final var result = journalWithRules("function filter() { return null; }");

			assertThat(result.err())
				.isEmpty();
			assertThat(result.out())
				.isEmpty();
		}

		@Test
		void test_rulesWithoutFilterFunctionStopJournal() throws Exception {

			final var result = journalWithRules("var other = 1;");

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("has no 'filter' function");
		}

		@Test
		void test_rulesWithFilterWhichIsNotFunctionStopJournal() throws Exception {

			final var result = journalWithRules("var filter = 1;");

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("has no 'filter' function");
		}

		@Test
		void test_emptyObjectResultSendsEntry() throws Exception {

			final var filterBody = """
				return {};
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, ENTRY);
			final var message = frameMessage(frames.get(0));

			assertThat(frames)
				.hasSize(1);
			assertThat(message)
				.isEqualTo("hello");
		}
	}

	@Nested
	class RetryDelay {

		@Test
		void test_firstRetryDelayIsOneSecond() {

			final var delay = LogReceiverConnection.FIRST_RETRY_DELAY;

			assertThat(delay)
				.isEqualTo(Duration.ofSeconds(1));
		}

		@Test
		void test_delayIsDoubled() {

			final var delay = LogReceiverConnection.nextRetryDelay(Duration.ofSeconds(3));

			assertThat(delay)
				.isEqualTo(Duration.ofSeconds(6));
		}

		@Test
		void test_delaysGrowUpToMaximum() {

			final var delays = new ArrayList<Duration>();
			var delay = LogReceiverConnection.FIRST_RETRY_DELAY;

			for (int i = 0; i < 8; i++) {
				delays.add(delay);
				delay = LogReceiverConnection.nextRetryDelay(delay);
			}

			assertThat(delays)
				.containsExactly(
					Duration.ofSeconds(1),
					Duration.ofSeconds(2),
					Duration.ofSeconds(4),
					Duration.ofSeconds(8),
					Duration.ofSeconds(16),
					Duration.ofSeconds(32),
					Duration.ofSeconds(60),
					Duration.ofSeconds(60));
		}

		@Test
		void test_delayIsCutToMaximum() {

			final var delay = LogReceiverConnection.nextRetryDelay(Duration.ofSeconds(40));

			assertThat(delay)
				.isEqualTo(LogReceiverConnection.MAX_RETRY_DELAY)
				.isEqualTo(Duration.ofSeconds(60));
		}

		@Test
		void test_maximumDelayStaysTheSame() {

			final var delay = LogReceiverConnection.nextRetryDelay(LogReceiverConnection.MAX_RETRY_DELAY);

			assertThat(delay)
				.isEqualTo(LogReceiverConnection.MAX_RETRY_DELAY);
		}
	}

	@Nested
	class ProcessHeader {

		static final String FILTER_BODY = """
			return {
			  application: 'App',
			};
			""";

		@TempDir
		Path tempDir;

		/**
		 * @param frame the syslog frame
		 * @param index the index of the header field, 3 for APP-NAME and 4 for PROCID
		 * @return The header field of the syslog frame.
		 */
		String headerField(final String frame, final int index) {
			return frame.split(" ")[index];
		}

		@Test
		void test_commIsSentAsAppName() throws Exception {

			final var stdin = """
				{\
				  "MESSAGE": "hello",\
				  "SYSLOG_IDENTIFIER": "ident",\
				  "_COMM": "comm"\
				}
				""";

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, stdin);
			final var appName = headerField(frames.get(0), 3);

			assertThat(appName)
				.isEqualTo("comm");
		}

		@Test
		void test_unknownIsSentAsAppNameWithoutComm() throws Exception {

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, stdin);
			final var appName = headerField(frames.get(0), 3);

			assertThat(appName)
				.isEqualTo("unknown");
		}

		@Test
		void test_pidIsSentAsProcId() throws Exception {

			final var stdin = """
				{"MESSAGE": "hello", "_PID": "1234"}
				""";

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, stdin);
			final var procId = headerField(frames.get(0), 4);

			assertThat(procId)
				.isEqualTo("1234");
		}

		@Test
		void test_zeroIsSentAsProcIdWithoutPid() throws Exception {

			final var stdin = """
				{"MESSAGE": "hello"}
				""";

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, stdin);
			final var procId = headerField(frames.get(0), 4);

			assertThat(procId)
				.isEqualTo("0");
		}

		@Test
		void test_zeroIsSentAsProcIdForInvalidPid() throws Exception {

			final var stdin = """
				{"MESSAGE": "blank", "_PID": "  "}
				{"MESSAGE": "text", "_PID": "abc"}
				{"MESSAGE": "spaces", "_PID": " 42 "}
				""";

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, stdin);
			final var blank = headerField(frames.get(0), 4);
			final var text = headerField(frames.get(1), 4);
			final var spaces = headerField(frames.get(2), 4);

			assertThat(frames)
				.hasSize(3);
			assertThat(blank)
				.isEqualTo("0");
			assertThat(text)
				.isEqualTo("0");
			assertThat(spaces)
				.isEqualTo("42");
		}
	}

	@Nested
	class TestCommand {

		/**
		 * The result of the test command and the syslog frames received by the Log Receiver.
		 */
		record Sent(Result result, List<String> frames) {}

		/**
		 * Run the test command with the given extra options and message to the local Log
		 * Receiver.
		 *
		 * @return The result of the command and the received syslog frames.
		 */
		Sent sendTestCommand(final String... extra) throws Exception {

			final var receiver = new LogReceiver();
			final var args = new ArrayList<String>(List.of(
				"test",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(receiver.port()),
				"--mac", "AA:BB:CC:DD:EE:FF"));

			args.addAll(List.of(extra));

			final var result = execute(args.toArray(String[]::new));

			receiver.close();

			final var frames = receiver.frames();

			return new Sent(result, frames);
		}

		@Test
		void test_testCommandSendsLogEntry() throws Exception {

			final var sent = sendTestCommand(
				"-a", "My App",
				"-n", "myapp",
				"-c", "Test Events",
				"Test message");

			final var result = sent.result();
			final var frames = sent.frames();
			final var frame = frames.get(0);
			final var header = frame.split(" ");
			final var processName = header[3];
			final var messageType = header[5];
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var user = sdParam(frame, "user");
			final var message = frameMessage(frame);
			final var expectedApplication = new LogApplication("My App", "myapp");
			final var expectedCategory = new LogCategory("Test Events");
			final var expectedMessageType = LogEntry.getDefaultMessageType(expectedApplication, expectedCategory);

			assertThat(result.exitCode())
				.isZero();
			assertThat(frames)
				.hasSize(1);
			assertThat(frame)
				.startsWith("<14>1 ");
			assertThat(processName)
				.isEqualTo("myapp");
			assertThat(messageType)
				.isEqualTo(expectedMessageType);
			assertThat(application)
				.isEqualTo("My App");
			assertThat(category)
				.isEqualTo("Test Events");
			assertThat(user)
				.isEqualTo(System.getProperty("user.name"));
			assertThat(message)
				.isEqualTo("Test message");
		}

		@Test
		void test_testCommandSendsGivenLevel() throws Exception {

			final var warning = sendTestCommand(
				"-a", "App",
				"-n", "app",
				"-c", "Cat",
				"-l", "warning",
				"hello");
			final var error = sendTestCommand(
				"-a", "App",
				"-n", "app",
				"-c", "Cat",
				"--level", "ERROR",
				"hello");
			final var warningFrames = warning.frames();
			final var errorFrames = error.frames();
			final var warningFrame = warningFrames.get(0);
			final var errorFrame = errorFrames.get(0);

			assertThat(warningFrame)
				.startsWith("<12>1 ");
			assertThat(errorFrame)
				.startsWith("<11>1 ");
		}

		@Test
		void test_testCommandRequiresApplicationProcessAndCategory() throws Exception {

			final var sent = sendTestCommand("hello");
			final var result = sent.result();
			final var frames = sent.frames();

			assertThat(result.exitCode())
				.isNotZero();
			assertThat(result.err())
				.contains("--application")
				.contains("--process-name")
				.contains("--category");
			assertThat(frames)
				.isEmpty();
		}
	}

	@Nested
	class HostnameOption {

		static final String FILTER_BODY = """
			return {
			  application: 'App',
			};
			""";

		static final String ENTRY = """
			{"MESSAGE": "hello"}
			""";

		@TempDir
		Path tempDir;

		@Test
		void test_hostnameOptionIsSentInHeaderAndComputer() throws Exception {

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, ENTRY, "--hostname", "my-box");
			final var frame = frames.get(0);
			final var header = frame.split(" ");
			final var hostname = header[2];
			final var computer = sdParam(frame, "computer");

			assertThat(hostname)
				.isEqualTo("my-box");
			assertThat(computer)
				.isEqualTo("my-box");
		}

		@Test
		void test_systemHostnameIsUsedWithoutOption() throws Exception {

			final var systemHostname = Files
				.readString(Path.of("/proc/sys/kernel/hostname"))
				.trim();

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, ENTRY);
			final var frame = frames.get(0);
			final var header = frame.split(" ");
			final var hostname = header[2];
			final var computer = sdParam(frame, "computer");

			assertThat(hostname)
				.isEqualTo(systemHostname);
			assertThat(computer)
				.isEqualTo(systemHostname);
		}

		@Test
		void test_hostnameWithSpaceIsValidInHeader() throws Exception {

			final var frames = sendJournalEntries(tempDir, FILTER_BODY, ENTRY, "--hostname", "my box");
			final var frame = frames.get(0);
			final var header = frame.split(" ");
			final var hostname = header[2];
			final var computer = sdParam(frame, "computer");

			assertThat(hostname)
				.isEqualTo("my_box");
			assertThat(computer)
				.isEqualTo("my box");
		}
	}

	@Nested
	class CursorShutdownHook {

		@TempDir
		Path tempDir;

		/**
		 * Wait until the condition is true, at most the given time.
		 *
		 * @return True when the condition became true in time.
		 */
		boolean waitUntil(final BooleanSupplier condition, final Duration timeout) throws InterruptedException {

			final var deadline = Instant.now().plus(timeout);

			while (Instant.now().isBefore(deadline)) {
				if (condition.getAsBoolean()) {
					return true;
				}
				Thread.sleep(50);
			}

			return condition.getAsBoolean();
		}

		/**
		 * The journal command runs in a separate JVM, because only a real JVM shutdown runs the
		 * shutdown hook. The process is stopped with SIGTERM, the same as systemd stops the
		 * service. The second cursor is not saved by the update, because it comes before the save
		 * interval passed, so only the shutdown hook can save it.
		 */
		@Test
		@Timeout(60)
		void test_lastCursorIsSavedWhenProcessIsTerminated() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			final var cursorFile = tempDir.resolve("journal.cursor");

			Files.writeString(rulesFile, "function filter() { return { application: 'App' }; }");

			final var java = Path
				.of(System.getProperty("java.home"), "bin", "java")
				.toString();

			try (final var receiver = new LogReceiver()) {

				final var process = new ProcessBuilder(
					java,
					"-cp", System.getProperty("java.class.path"),
					"qulog",
					"journal",
					"-s", "Test",
					"-h", "127.0.0.1",
					"-p", Integer.toString(receiver.port()),
					"--mac", "AA:BB:CC:DD:EE:FF",
					"-r", rulesFile.toString(),
					"--cursor-file", cursorFile.toString())
					.redirectError(ProcessBuilder.Redirect.DISCARD)
					.redirectOutput(ProcessBuilder.Redirect.DISCARD)
					.start();

				try (final var stdin = process.getOutputStream()) {

					final var entries = """
						{"MESSAGE": "first", "__CURSOR": "cursor-1"}
						{"MESSAGE": "second", "__CURSOR": "cursor-2"}
						""";

					stdin.write(entries.getBytes(UTF_8));
					stdin.flush();

					final var received = waitUntil(() -> receiver.frames().size() == 2, Duration.ofSeconds(30));
					final var cursorBeforeStop = Files.readString(cursorFile);

					// Process.destroy() also closes the standard input, so the journal command
					// can stop at the end of input and save the cursor without the shutdown hook.
					// ProcessHandle.destroy() only sends SIGTERM.

					process
						.toHandle()
						.destroy();

					final var stopped = process.waitFor(30, TimeUnit.SECONDS);
					final var cursorAfterStop = Files.readString(cursorFile);

					assertThat(received)
						.isTrue();
					assertThat(cursorBeforeStop)
						.isEqualTo("cursor-1");
					assertThat(stopped)
						.isTrue();
					assertThat(cursorAfterStop)
						.isEqualTo("cursor-2");
				}
			}
		}
	}

	@Nested
	class RealMacAddress {

		/**
		 * Find an address of a real network interface of this machine, which is up and has a
		 * hardware address, e.g. eth0 or wlan0.
		 *
		 * @return The address, or empty when there is no such interface (e.g. in a container
		 *         without network).
		 */
		Optional<InetAddress> findRealInterfaceAddress() throws SocketException {
			return NetworkInterface
				.networkInterfaces()
				.filter(RealMacAddress::isRealInterface)
				.flatMap(NetworkInterface::inetAddresses)
				.findFirst();
		}

		static boolean isRealInterface(final NetworkInterface iface) {
			try {
				final var mac = iface.getHardwareAddress();
				return iface.isUp() && !iface.isLoopback() && mac != null && mac.length == 6;
			} catch (SocketException e) {
				return false; // the interface cannot be used in the test
			}
		}

		@Test
		void test_macAddressIsReadFromRealInterface() throws Exception {

			final var found = findRealInterfaceAddress();

			assumeTrue(found.isPresent(), "No real network interface with MAC address");

			final var address = found.get();
			final var iface = NetworkInterface.getByInetAddress(address);
			final var bytes = iface.getHardwareAddress();
			final var expected = HexFormat
				.ofDelimiter(":")
				.withUpperCase()
				.formatHex(bytes);
			final var mac = qulog.getLocalMacAddressFrom(address);

			assertThat(mac)
				.isEqualTo(expected)
				.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}");
		}

		@Test
		void test_loopbackHasNoMacAddress() {

			final var loopback = getLoopbackAddress();
			final var thrown = catchThrowable(() -> qulog.getLocalMacAddressFrom(loopback));

			assertThat(thrown)
				.isInstanceOf(MacAddressDetectionException.class)
				.hasMessageContaining(loopback.getHostAddress())
				.hasMessageContaining("--mac");
		}

		@Test
		void test_addressOfNoInterfaceHasNoMacAddress() throws Exception {

			final var address = InetAddress.getByName("192.0.2.10");
			final var thrown = catchThrowable(() -> qulog.getLocalMacAddressFrom(address));

			assertThat(thrown)
				.isInstanceOf(MacAddressDetectionException.class)
				.hasMessageContaining("192.0.2.10");
		}

		@Test
		void test_macAddressIsLowerCaseInLogSource() {

			final var source = new LogSource("Test", "192.0.2.10", "AA:BB:CC:DD:EE:FF", "host");
			final var mac = source.mac();

			assertThat(mac)
				.isEqualTo("aa:bb:cc:dd:ee:ff");
		}
	}

	@Nested
	class JournalLines {

		/**
		 * The read lines and the lengths of the skipped lines.
		 */
		record Lines(List<String> lines, List<Long> skipped) {}

		/**
		 * Read all lines with the given maximum line length.
		 *
		 * @return The read lines and the lengths of the skipped lines.
		 */
		Lines readAll(final String input, final int maxLength) throws IOException {

			final var skipped = new ArrayList<Long>();
			final var lines = new ArrayList<String>();

			try (final var reader = new JournalLineReader(new StringReader(input), maxLength)) {
				for (var line = reader.readLine(); line != null; line = reader.readLine()) {
					if (line.isTooLong()) {
						skipped.add(line.length());
					} else {
						lines.add(line.text());
					}
				}
			}

			return new Lines(lines, skipped);
		}

		@Test
		void test_linesAreRead() throws Exception {

			final var result = readAll("first\nsecond\r\n\nlast", 100);
			final var lines = result.lines();
			final var skipped = result.skipped();

			assertThat(lines)
				.containsExactly("first", "second", "", "last");
			assertThat(skipped)
				.isEmpty();
		}

		@Test
		void test_tooLongLineIsSkipped() throws Exception {

			final var result = readAll("short\n" + "x".repeat(11) + "\nnext\n", 10);
			final var lines = result.lines();
			final var skipped = result.skipped();

			assertThat(lines)
				.containsExactly("short", "next");
			assertThat(skipped)
				.containsExactly(11L);
		}

		@Test
		void test_lineOfMaximumLengthIsRead() throws Exception {

			final var result = readAll("x".repeat(10) + "\n", 10);
			final var lines = result.lines();

			assertThat(lines)
				.containsExactly("x".repeat(10));
		}

		@Test
		void test_tooLongLineLongerThanBufferIsSkipped() throws Exception {

			final var longLine = "y".repeat(100_000);
			final var result = readAll("a\n" + longLine + "\nb\n", 1000);
			final var lines = result.lines();
			final var skipped = result.skipped();

			assertThat(lines)
				.containsExactly("a", "b");
			assertThat(skipped)
				.containsExactly(100_000L);
		}

		@Test
		void test_tooLongLastLineWithoutLineBreakIsSkipped() throws Exception {

			final var result = readAll("a\n" + "z".repeat(20), 10);
			final var lines = result.lines();
			final var skipped = result.skipped();

			assertThat(lines)
				.containsExactly("a");
			assertThat(skipped)
				.containsExactly(20L);
		}

		@Test
		void test_emptyInputHasNoLines() throws Exception {

			final var result = readAll("", 10);
			final var lines = result.lines();

			assertThat(lines)
				.isEmpty();
		}

		@Test
		void test_beginningOfTooLongLineIsKept() throws Exception {

			final var longLine = "{\"__CURSOR\":\"c1\"," + "x".repeat(5000);

			try (final var reader = new JournalLineReader(new StringReader(longLine + "\n"), 1000)) {

				final var line = reader.readLine();
				final var text = line.text();

				assertThat(line.isTooLong())
					.isTrue();
				assertThat(line.length())
					.isEqualTo(longLine.length());
				assertThat(text)
					.hasSize(JournalLineReader.TOO_LONG_LINE_PREFIX_LENGTH)
					.startsWith("{\"__CURSOR\":\"c1\",");
			}
		}

		@Test
		void test_fieldsAreReadFromBeginningOfTooLongLine() {

			final var prefix = """
				{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1764000000000000","_COMM":"bigapp","MESSAGE":"xxxx""";

			final var fields = qulog.journal.getTooLongLineFields(prefix);

			assertThat(fields)
				.containsEntry("__CURSOR", "s=abc;i=1")
				.containsEntry("__REALTIME_TIMESTAMP", "1764000000000000")
				.containsEntry("_COMM", "bigapp")
				.doesNotContainKey("SYSLOG_IDENTIFIER");
		}

		@Test
		void test_damagedTimeIsNotReadFromTooLongLine() {

			final var fields = qulog.journal.getTooLongLineFields("{\"__REALTIME_TIMESTAMP\":\"abc\",");

			assertThat(fields)
				.doesNotContainKey("__REALTIME_TIMESTAMP");
		}

		@Test
		void test_tooLongEntryIsSkippedWithWarningAndInternalEvent() throws Exception {

			final var rulesFile = Files.createTempFile("rules", ".js");
			Files.writeString(rulesFile, """
				function filter() {
				  return {
				    application: 'App',
				  };
				}
				""");

			final var cursorFile = Files.createTempFile("journal", ".cursor");
			Files.delete(cursorFile);

			final var longMessage = "x".repeat(JournalLineReader.MAX_LINE_LENGTH);
			final var tooLong = "{\"__CURSOR\":\"big\",\"__REALTIME_TIMESTAMP\":\"1764000000000000\",\"_COMM\":\"bigapp\",\"MESSAGE\":\"" + longMessage + "\"}";
			final var stdin = tooLong + "\n";

			final var receiver = new LogReceiver();
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(receiver.port()),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--cursor-file", cursorFile.toString());

			receiver.close();

			final var frames = receiver.frames();
			final var frame = frames.get(0);
			final var header = frame.split(" ");
			final var application = sdParam(frame, "application");
			final var category = sdParam(frame, "category");
			final var message = frameMessage(frame);
			final var cursor = Files.readString(cursorFile);
			final var entryTime = qulog.getEventDateTime(json("__REALTIME_TIMESTAMP", "1764000000000000"));
			final var expectedTimestamp = entryTime.format(LogEntry.TIMESTAMP_FORMAT);
			final var timestamp = header[1];
			final var messageType = header[5];

			Files.delete(rulesFile);
			Files.delete(cursorFile);

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.err())
				.contains("Journal entry from bigapp with " + tooLong.length() + " characters is longer than");
			assertThat(frames)
				.hasSize(1);
			assertThat(frame)
				.startsWith("<11>1 ");
			assertThat(timestamp)
				.isEqualTo(expectedTimestamp);
			assertThat(messageType)
				.isEqualTo(qulog.journal.TYPE_ENTRY_TOO_LONG);
			assertThat(application)
				.isEqualTo("qulog");
			assertThat(category)
				.isEqualTo("qulog Errors");
			assertThat(message)
				.startsWith("Journal entry from bigapp with " + tooLong.length() + " characters");
			assertThat(cursor)
				.isEqualTo("big");
		}

		@Test
		void test_internalEventIsPrintedInDryRun() throws Exception {

			final var rulesFile = Files.createTempFile("rules", ".js");
			Files.writeString(rulesFile, """
				function filter() {
				  return {
				    application: 'App',
				  };
				}
				""");

			final var longMessage = "x".repeat(JournalLineReader.MAX_LINE_LENGTH);
			final var tooLong = "{\"MESSAGE\":\"" + longMessage + "\"}";
			final var stdin = tooLong + "\n{\"MESSAGE\":\"after\"}\n";

			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--dry-run");

			Files.delete(rulesFile);

			final var frames = result.out().lines().toList();
			final var internal = frames.get(0);
			final var after = frameMessage(frames.get(1));

			assertThat(result.exitCode())
				.isZero();
			assertThat(frames)
				.hasSize(2);
			assertThat(internal)
				.startsWith("<11>1 ")
				.contains(qulog.journal.TYPE_ENTRY_TOO_LONG);
			assertThat(after)
				.isEqualTo("after");
		}
	}

	@Nested
	class RulesReloadEvent {

		@TempDir
		Path tempDir;

		/**
		 * The journal command checks the rules file at most every 5 seconds, so the test writes the
		 * broken rules when the first entry is sent, and gives the second entry after this interval.
		 */
		@Test
		@Timeout(30)
		void test_failedReloadSendsInternalEventAndKeepsPreviousRules() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");

			Files.writeString(rulesFile, """
				function filter() {
				  return {
				    application: 'App',
				    message: 'old rules ' + $LOG.MESSAGE,
				  };
				}
				""");

			final var receiver = new LogReceiver();
			final var stdin = new PipedOutputStream();
			final var input = new PipedInputStream(stdin);
			final var originalStdin = System.in;

			final var writer = new Thread(() -> {
				try (stdin) {
					stdin.write("{\"MESSAGE\":\"first\"}\n".getBytes(UTF_8));
					stdin.flush();

					// change the rules only when the first entry is sent, so the old rules are loaded

					while (receiver.frames().isEmpty()) {
						Thread.sleep(50);
					}

					final var modified = Files.getLastModifiedTime(rulesFile).toInstant().plusSeconds(60);
					Files.writeString(rulesFile, "var broken = 1;");
					Files.setLastModifiedTime(rulesFile, FileTime.from(modified));

					Thread.sleep(Rules.DEFAULT_CHECK_INTERVAL.plusMillis(500));

					stdin.write("{\"MESSAGE\":\"second\"}\n".getBytes(UTF_8));
				} catch (Exception e) {
					throw new RuntimeException(e);
				}
			});

			System.setIn(input);

			final Result result;

			try {
				writer.start();
				result = execute(
					"journal",
					"-s", "Test",
					"-h", "127.0.0.1",
					"-p", Integer.toString(receiver.port()),
					"--mac", "AA:BB:CC:DD:EE:FF",
					"-r", rulesFile.toString());
				writer.join();
			} finally {
				System.setIn(originalStdin);
			}

			receiver.close();

			final var frames = receiver.frames();
			final var first = frameMessage(frames.get(0));
			final var event = frames.get(1);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];
			final var second = frameMessage(frames.get(2));

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.err())
				.contains("Failed to reload rules file");
			assertThat(frames)
				.hasSize(3);
			assertThat(first)
				.isEqualTo("old rules first");
			assertThat(event)
				.startsWith("<11>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_RELOAD_FAILED);
			assertThat(eventMessage)
				.contains("Failed to reload rules file")
				.contains("has no 'filter' function");
			assertThat(second)
				.isEqualTo("old rules second");
		}
	}

	@Nested
	class RulesLoadEvent {

		@TempDir
		Path tempDir;

		@Test
		void test_failedLoadAtStartSendsInternalEventAndStops() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");

			Files.writeString(rulesFile, "var broken = 1;");

			final var receiver = new LogReceiver();
			final var result = executeWithStdin("{\"MESSAGE\":\"first\"}\n",
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", Integer.toString(receiver.port()),
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			receiver.close();

			final var frames = receiver.frames();
			final var event = frames.get(0);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(result.exitCode())
				.isEqualTo(1);
			assertThat(frames)
				.hasSize(1);
			assertThat(event)
				.startsWith("<11>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_LOAD_FAILED);
			assertThat(eventMessage)
				.contains("Failed to load rules file " + rulesFile)
				.contains("has no 'filter' function");
		}

		@Test
		void test_failedLoadAtStartPrintsInternalEventInDryRun() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");

			Files.writeString(rulesFile, "function filter( {");

			final var result = executeWithStdin("",
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", "1",
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString(),
				"--dry-run");

			assertThat(result.exitCode())
				.isEqualTo(1);
			assertThat(result.out())
				.startsWith("<11>1 ")
				.contains(" " + qulog.journal.TYPE_RULES_LOAD_FAILED + " ")
				.contains("Failed to load rules file " + rulesFile);
		}
	}

	@Nested
	class LogReceiverBackEvent {

		@TempDir
		Path tempDir;

		/**
		 * The Log Receiver stops after the first entry is delivered, and starts again on the same
		 * port a while after the second entry is given.
		 */
		@Test
		@Timeout(30)
		void test_logReceiverBackSendsInternalEventAfterEntry() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");

			Files.writeString(rulesFile, """
				function filter() {
				  return {
				    application: 'App',
				  };
				}
				""");

			final var firstReceiver = new LogReceiver();
			final var port = firstReceiver.port();
			final var secondReceiver = new AtomicReference<LogReceiver>();
			final var stdin = new PipedOutputStream();
			final var input = new PipedInputStream(stdin);
			final var originalStdin = System.in;

			final var writer = new Thread(() -> {
				try (stdin) {
					stdin.write("{\"MESSAGE\":\"first\"}\n".getBytes(UTF_8));
					stdin.flush();

					while (firstReceiver.frames().isEmpty()) {
						Thread.sleep(50);
					}

					firstReceiver.stop();

					stdin.write("{\"MESSAGE\":\"second\"}\n".getBytes(UTF_8));
					stdin.flush();

					Thread.sleep(1500);

					secondReceiver.set(new LogReceiver(port, false));
				} catch (Exception e) {
					throw new RuntimeException(e);
				}
			});

			System.setIn(input);

			final Result result;

			try {
				writer.start();
				result = execute(
					"journal",
					"-s", "Test",
					"-h", "127.0.0.1",
					"-p", Integer.toString(port),
					"--mac", "AA:BB:CC:DD:EE:FF",
					"-r", rulesFile.toString());
				writer.join();
			} finally {
				System.setIn(originalStdin);
			}

			secondReceiver.get().close();

			final var firstFrames = firstReceiver.frames();
			final var secondFrames = secondReceiver.get().frames();
			final var second = frameMessage(secondFrames.get(0));
			final var event = secondFrames.get(1);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(result.exitCode())
				.isZero();
			assertThat(result.err())
				.contains("Log Receiver is not available, waiting until it is back")
				.contains("Log Receiver is available again after ");
			assertThat(firstFrames)
				.hasSize(1);
			assertThat(secondFrames)
				.hasSize(2);
			assertThat(second)
				.isEqualTo("second");
			assertThat(event)
				.startsWith("<12>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_LOG_RECEIVER_BACK);
			assertThat(eventMessage)
				.startsWith("Log Receiver is available again after ")
				.contains(" s, log entry delivered after ")
				.endsWith(" failed attempts");
		}

		@Test
		void test_formatDurationShowsOnlySecondsBelowMinute() {

			final var text = qulog.formatDuration(Duration.ofMillis(5900));

			assertThat(text)
				.isEqualTo("5 s");
		}

		@Test
		void test_formatDurationShowsMinutesAndSeconds() {

			final var text = qulog.formatDuration(Duration.ofSeconds(12 * 60));

			assertThat(text)
				.isEqualTo("12 min 0 s");
		}

		@Test
		void test_formatDurationShowsHoursMinutesAndSeconds() {

			final var text = qulog.formatDuration(Duration.ofSeconds(26 * 3600 + 5));

			assertThat(text)
				.isEqualTo("26 h 0 min 5 s");
		}
	}

	@Nested
	class EntryFailedEvent {

		static final Instant START = Instant.parse("2026-12-05T10:00:00Z");

		@TempDir
		Path tempDir;

		@Test
		void test_rulesExceptionSendsOneInternalEventForManyEntries() throws Exception {

			final var filterBody = """
				throw new Error('boom ' + $LOG.MESSAGE);
				""";
			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"third"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var event = frames.get(0);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(frames)
				.hasSize(1);
			assertThat(event)
				.startsWith("<11>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_ENTRY_FAILED);
			assertThat(eventMessage)
				.startsWith("Failed to process journal entry: ")
				.contains("boom first");
		}

		@Test
		void test_invalidRulesResultSendsOneInternalEventForManyEntries() throws Exception {

			final var filterBody = """
				return ['a'];
				""";
			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"third"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var event = frames.get(0);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(frames)
				.hasSize(1);
			assertThat(event)
				.startsWith("<12>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_RULES_RESULT_INVALID);
			assertThat(eventMessage)
				.isEqualTo("Rules returned unexpected result, skipping entry: an array");
		}

		@Test
		void test_unknownLevelSendsOneInternalEventForManyEntries() throws Exception {

			final var filterBody = """
				return {
				  application: 'App',
				  level: 'critical',
				};
				""";
			final var stdin = """
				{"MESSAGE":"first"}
				{"MESSAGE":"second"}
				{"MESSAGE":"third"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin);
			final var event = frames.get(1);
			final var eventType = event.split(" ")[5];

			assertThat(frames)
				.hasSize(4);
			assertThat(frameMessage(frames.get(0)))
				.isEqualTo("first");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_UNKNOWN_LEVEL);
			assertThat(frameMessage(frames.get(2)))
				.isEqualTo("second");
			assertThat(frameMessage(frames.get(3)))
				.isEqualTo("third");
		}

		@Test
		void test_cursorSaveFailureSendsOneInternalEventForManyEntries() throws Exception {

			final var cursorFile = tempDir
				.resolve("missing")
				.resolve("cursor");
			final var filterBody = """
				return {
				  application: 'App',
				};
				""";
			final var stdin = """
				{"MESSAGE":"first","__CURSOR":"c1"}
				{"MESSAGE":"second","__CURSOR":"c2"}
				{"MESSAGE":"third","__CURSOR":"c3"}
				""";

			final var frames = sendJournalEntries(tempDir, filterBody, stdin, "--cursor-file", cursorFile.toString());
			final var event = frames.get(1);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(frames)
				.hasSize(4);
			assertThat(frameMessage(frames.get(0)))
				.isEqualTo("first");
			assertThat(event)
				.startsWith("<12>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_CURSOR_SAVE_FAILED);
			assertThat(eventMessage)
				.startsWith("Failed to save journal cursor, some journal entries can be sent twice after a restart: ")
				.contains("NoSuchFileException");
			assertThat(frameMessage(frames.get(2)))
				.isEqualTo("second");
			assertThat(frameMessage(frames.get(3)))
				.isEqualTo("third");
		}

		@Test
		void test_firstOccurrenceIsReportedAtOnce() {

			final var limiter = new RepeatedEventLimiter(Duration.ofMinutes(5));

			limiter.add("error 1");

			final var report = limiter.poll(START);

			assertThat(report)
				.contains(new RepeatedEventLimiter.Report(1, null, "error 1"));
		}

		@Test
		void test_nothingIsReportedWithoutOccurrences() {

			final var limiter = new RepeatedEventLimiter(Duration.ofMinutes(5));

			final var report = limiter.poll(START);

			assertThat(report)
				.isEmpty();
		}

		@Test
		void test_nextOccurrencesWaitForInterval() {

			final var limiter = new RepeatedEventLimiter(Duration.ofMinutes(5));

			limiter.add("error 1");
			limiter.poll(START);
			limiter.add("error 2");

			final var report = limiter.poll(START.plus(Duration.ofMinutes(4)));

			assertThat(report)
				.isEmpty();
		}

		@Test
		void test_nextOccurrencesAreReportedTogetherAfterInterval() {

			final var limiter = new RepeatedEventLimiter(Duration.ofMinutes(5));

			limiter.add("error 1");
			limiter.poll(START);
			limiter.add("error 2");
			limiter.poll(START.plus(Duration.ofMinutes(1)));
			limiter.add("error 3");

			final var report = limiter.poll(START.plus(Duration.ofMinutes(5)));

			assertThat(report)
				.contains(new RepeatedEventLimiter.Report(2, Duration.ofMinutes(5), "error 3"));
		}

		@Test
		void test_reportedOccurrencesAreNotReportedAgain() {

			final var limiter = new RepeatedEventLimiter(Duration.ofMinutes(5));

			limiter.add("error 1");
			limiter.poll(START);

			final var report = limiter.poll(START.plus(Duration.ofMinutes(10)));

			assertThat(report)
				.isEmpty();
		}

		@Test
		void test_messageOfOneOccurrenceHasError() {

			final var report = new RepeatedEventLimiter.Report(1, Duration.ofMinutes(7), "boom");

			final var message = report.toMessage("Failed to process journal entry", "Failed to process %s journal entries");

			assertThat(message)
				.isEqualTo("Failed to process journal entry: boom");
		}

		@Test
		void test_messageOfManyOccurrencesHasCountPeriodAndLastError() {

			final var report = new RepeatedEventLimiter.Report(12, Duration.ofMinutes(5), "boom");

			final var message = report.toMessage("Failed to process journal entry", "Failed to process %s journal entries");

			assertThat(message)
				.isEqualTo("Failed to process 12 journal entries in the last 5 min 0 s, the last one: boom");
		}
	}

	@Nested
	class LogLevelOrder {

		static final String RULES_WITH_LEVEL = """
			function filter() {
			  return { application: 'App', level: 'error' };
			}
			""";

		static final String RULES_WITHOUT_LEVEL = """
			function filter() {
			  return { application: 'App' };
			}
			""";

		@TempDir
		Path tempDir;

		/**
		 * Send one journal entry through the journal command to the local Log Receiver.
		 *
		 * @return The received syslog frame.
		 */
		String sendJournalEntry(final String rules, final String entry, final String... options) throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, rules);

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var args = new ArrayList<String>(List.of(
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString()));

			args.addAll(List.of(options));

			final var result = executeWithStdin(entry + "\n", args.toArray(String[]::new));

			receiver.close();

			final var frames = receiver.frames();

			assertThat(result.exitCode())
				.isZero();
			assertThat(frames)
				.hasSize(1);

			return frames.get(0);
		}

		@Test
		void test_levelOptionHasPrecedenceOverRulesAndPriority() throws Exception {

			final var entry = """
				{"MESSAGE":"hello","PRIORITY":"6"}""";
			final var frame = sendJournalEntry(RULES_WITH_LEVEL, entry, "--level", "WARNING");

			assertThat(frame)
				.startsWith("<12>1 ");
		}

		@Test
		void test_rulesLevelHasPrecedenceOverPriority() throws Exception {

			final var entry = """
				{"MESSAGE":"hello","PRIORITY":"6"}""";
			final var frame = sendJournalEntry(RULES_WITH_LEVEL, entry);

			assertThat(frame)
				.startsWith("<11>1 ");
		}

		@Test
		void test_priorityIsUsedWhenRulesHaveNoLevel() throws Exception {

			final var entry = """
				{"MESSAGE":"hello","PRIORITY":"4"}""";
			final var frame = sendJournalEntry(RULES_WITHOUT_LEVEL, entry);

			assertThat(frame)
				.startsWith("<12>1 ");
		}

		@Test
		void test_blankRulesLevelIsIgnored() throws Exception {

			final var rules = """
				function filter() {
				  return {
				    application: 'App',
				    level: '  ',
				  };
				}
				""";

			final var entry = """
				{"MESSAGE":"hello","PRIORITY":"4"}""";
			final var frame = sendJournalEntry(rules, entry);

			assertThat(frame)
				.startsWith("<12>1 ");
		}

		@Test
		void test_unknownRulesLevelIsIgnoredWithWarning() throws Exception {

			final var rulesFile = tempDir.resolve("rules.js");
			Files.writeString(rulesFile, """
				function filter() {
				  return {
				    application: 'App',
				    level: 'critical',
				  };
				}
				""");

			final var stdin = """
				{"MESSAGE":"hello","PRIORITY":"4"}
				""";

			final var receiver = new LogReceiver();
			final var port = Integer.toString(receiver.port());
			final var result = executeWithStdin(stdin,
				"journal",
				"-s", "Test",
				"-h", "127.0.0.1",
				"-p", port,
				"--mac", "AA:BB:CC:DD:EE:FF",
				"-r", rulesFile.toString());

			receiver.close();

			final var frames = receiver.frames();
			final var frame = frames.get(0);

			assertThat(result.exitCode())
				.isZero();
			final var event = frames.get(1);
			final var eventMessage = frameMessage(event);
			final var eventType = event.split(" ")[5];

			assertThat(result.err())
				.contains("Unknown log level 'critical'");
			assertThat(frames)
				.hasSize(2);
			assertThat(frame)
				.startsWith("<12>1 ");
			assertThat(event)
				.startsWith("<12>1 ");
			assertThat(eventType)
				.isEqualTo(qulog.journal.TYPE_UNKNOWN_LEVEL);
			assertThat(eventMessage)
				.isEqualTo("Unknown log level in rules result, the journal priority is used: critical");
		}

		@Test
		void test_rulesLevelIsCaseInsensitive() throws Exception {

			final var rules = """
				function filter() {
				  return {
				    application: 'App',
				    level: ' Warning ',
				  };
				}
				""";

			final var entry = """
				{"MESSAGE":"hello","PRIORITY":"3"}""";
			final var frame = sendJournalEntry(rules, entry);

			assertThat(frame)
				.startsWith("<12>1 ");
		}

		@Test
		void test_infoIsUsedWhenThereIsNoOtherLevel() throws Exception {

			final var entry = """
				{"MESSAGE":"hello"}""";
			final var frame = sendJournalEntry(RULES_WITHOUT_LEVEL, entry);

			assertThat(frame)
				.startsWith("<14>1 ");
		}
	}

	/**
	 * Shows the live progress in the terminal while tests run, e.g. "Running test 4/34: name". The
	 * console launcher prints the tests tree only at the end, because it must know all tests of a
	 * group to draw the tree. The progress line is removed after each test, so it does not mix with
	 * the tree. Without a terminal (e.g. in GitHub Actions) nothing is shown. JUnit finds this
	 * listener with the Java service loader, see the //FILES line at the top of this file.
	 */
	public static class ProgressListener implements TestExecutionListener {

		private static final int MAX_NAME_LENGTH = 60;

		/**
		 * Spinner animation frames, made of Braille dots, the same as in many terminal tools.
		 */
		private static final String[] SPINNER = { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };

		private static final long SPINNER_INTERVAL_MS = 80;

		private final boolean enabled = isTerminal();
		private ScheduledExecutorService animator;
		private long total;
		private long started;
		private int frame;
		private String status = "";

		@Override
		public void testPlanExecutionStarted(final TestPlan plan) {

			total = plan.countTestIdentifiers(TestIdentifier::isTest);

			if (enabled) {
				animator = Executors.newSingleThreadScheduledExecutor(ProgressListener::newDaemonThread);
				animator.scheduleAtFixedRate(this::redraw, 0, SPINNER_INTERVAL_MS, TimeUnit.MILLISECONDS);
			}
		}

		@Override
		public synchronized void executionStarted(final TestIdentifier identifier) {
			if (enabled && identifier.isTest()) {
				started++;
				status = "Running test " + started + "/" + total + ": " + shorten(identifier.getDisplayName());
				redraw();
			}
		}

		@Override
		public synchronized void executionFinished(final TestIdentifier identifier, final TestExecutionResult result) {
			if (enabled && identifier.isTest()) {
				status = "";
				print("");
			}
		}

		@Override
		public void testPlanExecutionFinished(final TestPlan plan) {
			if (animator != null) {
				animator.shutdownNow();
			}
		}

		/**
		 * Draw the next spinner frame with the current status. It is called by the animator thread
		 * and when a test starts. Nothing is drawn between tests, so the line stays empty when the
		 * console launcher prints the tests tree at the end.
		 */
		private synchronized void redraw() {

			if (status.isEmpty()) {
				return;
			}

			final var spinner = SPINNER[frame++ % SPINNER.length];

			print(spinner + " " + status);
		}

		/**
		 * Replace the current terminal line with the text. The text must fit in one line, because
		 * the carriage return goes back only to the start of the current line.
		 */
		private static void print(final String text) {
			System.out.print("\r\033[K" + text);
			System.out.flush();
		}

		private static String shorten(final String name) {
			return name.length() > MAX_NAME_LENGTH ? name.substring(0, MAX_NAME_LENGTH - 3) + "..." : name;
		}

		private static boolean isTerminal() {
			final var console = System.console();
			return console != null && console.isTerminal();
		}

		/**
		 * The animator thread is a daemon, so it never keeps the JVM running after the tests.
		 */
		private static Thread newDaemonThread(final Runnable runnable) {
			final var thread = new Thread(runnable, "test-progress");
			thread.setDaemon(true);
			return thread;
		}
	}
}
