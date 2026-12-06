///usr/bin/env jbang "$0" "$@" ; exit $?

// JVM options for low memory and fast start, e.g. on Raspberry Pi. The serial GC and only the C1
// compiler (TieredStopAtLevel=1) need less memory and CPU than the defaults, and the heap is
// limited, because qulog keeps only one journal entry in memory at a time. CDS saves the loaded
// classes in an archive on the first run, so the next starts are faster. The CDS log is disabled,
// because the first run prints CDS warnings to the standard output.

//JAVA_OPTIONS -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -Xmx64m -Xss512k -Xlog:cds=off
//CDS

// Dependencies are minimal:
// - picocli - to gave nice command line interface
// - mozilla rhino - to run JS rules for journal processing
// - jackson-core - to parse JSON journal entries (streaming parser, small and fast to load)

//DEPS info.picocli:picocli:4.6.3
//DEPS org.mozilla:rhino:1.9.2
//DEPS tools.jackson.core:jackson-core:3.0.2

import static java.net.NetworkInterface.getByInetAddress;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.time.temporal.ChronoUnit.MICROS;
import static java.time.temporal.ChronoUnit.SECONDS;
import static java.util.Collections.emptyMap;
import static java.util.function.Predicate.not;
import static java.util.stream.Collectors.joining;
import static picocli.CommandLine.executeHelpRequest;
import static tools.jackson.core.JsonToken.END_ARRAY;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.StringJoiner;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.IntStream;
import java.util.zip.CRC32;

import org.mozilla.javascript.Context;
import org.mozilla.javascript.Function;
import org.mozilla.javascript.NativeArray;
import org.mozilla.javascript.ScriptRuntime;
import org.mozilla.javascript.Scriptable;
import org.mozilla.javascript.ScriptableObject;
import org.mozilla.javascript.Undefined;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.IDefaultValueProvider;
import picocli.CommandLine.IExecutionStrategy;
import picocli.CommandLine.ITypeConverter;
import picocli.CommandLine.Model.ArgSpec;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.ParseResult;
import picocli.CommandLine.ScopeType;
import picocli.CommandLine.Spec;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.json.JsonFactory;


/**
 * Utility to send logs to QuLog Center in QNAP NAS devices.
 *
 * @author Bartosz Firyn (sarxos)
 */
@Command(
	name = "qulog",
	version = qulog.VERSION,
	description = "Sends logs to QNAP NAS QuLog Center via TCP.",
	defaultValueProvider = ConfigFileDefaultValueProvider.class,
	sortOptions = false,
	subcommands = {
		qulog.test.class,
		qulog.journal.class,
	})
class qulog {

	static final String VERSION = "qulog 0.2";

	private static final IExecutionStrategy LAST_CMD = new CommandLine.RunLast();
	private static final DateTimeFormatter VERBOSE_DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

	/**
	 * Read system hostname from here.
	 */
	private static final File HOSTNAME_FILE = new File("/proc/sys/kernel/hostname");

	private static final String DEFAULT_LOG_RECEIVER_PORT = "1514";

	// CLI args

	@Option(
		order = 1,
		names = { "-s", "--source" },
		required = true,
		description = """
			A source name to display under the QuLog Service in
			the Sender Devices section. This name should be the
			primary grouping mechanism that can help us to find
			from which device logs are coming from. Please make
			sure the name is short but descriptive enough. This
			option is mandatory or the script will not run. The
			example source name: "Home LAN Server", "The Office
			Surveillance", "Minecraft Server", etc.%n""",
		paramLabel = "<name>",
		scope = ScopeType.INHERIT)
	private String optSourceName;

	@Option(
		order = 2,
		names = { "--mac" },
		description = """
			Optional MAC address of the source device. This can
			be used when device has multiple interfaces. QuLog
			Center uses MAC address to uniquely identify device
			in the Sender Devices list. When multiple addresses
			are used with the same sender name, the devices are
			merged into one, which is not desired. When address
			is not provided, it is automatically detected based
			on the network interface used to connect to a QuLog
			Center Log Receiver. The format of the address must
			be XX:XX:XX:XX:XX:XX (hexadecimal) where X is a hex
			digit (0-9, A-F).%n""",
		paramLabel = "<mac>",
		scope = ScopeType.INHERIT)
	private String optMacAddress;

	@Option(
		order = 3,
		names = { "--hostname" },
		description = """
			Optional source hostname to use when sending syslog
			messages to the QuLog Center Log Receiver. When not
			provided, the local system hostname is used instead
			(read from /proc/sys/kernel/hostname file).%n""",
		paramLabel = "<hostname>",
		scope = ScopeType.INHERIT)
	private String optHostname;

	@Option(
		order = 4,
		names = { "-h", "--host" },
		required = true,
		description = """
			Remote address (can be domain or IP) that points to
			where syslog messages will be delivered. Important:
			the Log Receiver in QuLog Center must be configured
			to listen for incoming syslog messages on this host
			address. The transfer protocol in Log Receiver must
			be set to TCP. This option is mandatory.%n""",
		paramLabel = "<address>",
		scope = ScopeType.INHERIT)
	private String optHost;

	@Option(
		order = 5,
		names = { "-p", "--port" },
		defaultValue = DEFAULT_LOG_RECEIVER_PORT,
		description = """
			Remote port on the QNAP host where Log Receiver has
			been configured to listen for incoming traffic. The
			default port for QuLog Center Log Receiver is 1514.
			Provide port number only if a different port should
			be used. This option is optional. Log Receiver must
			be configured with TCP port as this script uses the
			TCP only as more reliable option over UDP. When the
			port is not provided, default of ${DEFAULT-VALUE} is used.%n""",
		paramLabel = "<port>",
		scope = ScopeType.INHERIT)
	private Integer optPort;

	@Option(
		order = 6,
		names = { "-v", "--verbose" },
		description = """
			---------------------------------------------------
			Verbose mode. When enabled, the script will print a
			lot of debug informations to STDOUT to troubleshoot
			the problem.%n""",
		scope = ScopeType.INHERIT)
	private boolean optVerbose;

	// The standard help options from picocli (mixinStandardHelpOptions) cannot be used, because
	// their "-h" short name conflicts with "-h" of the --host option. The help option has only
	// the long name for this reason.

	@Option(
		order = 7,
		names = { "--help" },
		usageHelp = true,
		description = "Show help message and exit.",
		scope = ScopeType.INHERIT)
	private boolean optHelp;

	@Option(
		order = 8,
		names = { "-V", "--version" },
		versionHelp = true,
		description = "Print version information and exit.",
		scope = ScopeType.INHERIT)
	private boolean optVersion;

	/**
	 * Command specification injected by picocli. It gives access to the {@link CommandLine}
	 * instance, so {@link #error(Object, String, Exception)} writes errors to its error stream
	 * ({@link CommandLine#getErr()}) instead of directly to {@link System#err}. By default it is
	 * the standard error output, but tests can replace it with {@link CommandLine#setErr} and check
	 * the printed errors.
	 */
	@Spec
	private CommandSpec spec;

	// internal stuff

	private InetSocketAddress quLogSocketAddress;

	private LogSource source;

	void main(final String... args) {
		System.exit(newCommandLine().execute(args));
	}

	static CommandLine newCommandLine() {
		final var cmd = new qulog();
		return new CommandLine(cmd)
			.setExecutionStrategy(cmd::doInitBeforeExecution)
			.setExecutionExceptionHandler(cmd::handleExecutionException);
	}

	/**
	 * Print the error which stopped the command (e.g. a rules file which cannot be loaded) without
	 * the stack trace, which picocli prints by default. The stack trace is printed only in the
	 * verbose mode.
	 *
	 * @return The exit code 1.
	 */
	private int handleExecutionException(final Exception e, final CommandLine commandLine, final ParseResult parseResult) {
		error(this, "Command failed", e);
		return 1;
	}

	private int doInitBeforeExecution(final ParseResult args) {

		// Help and version do not need the connection to the Log Receiver, so print them
		// before the init.

		final var helpExitCode = executeHelpRequest(args);
		if (helpExitCode != null) {
			return helpExitCode;
		}

		// The main command does nothing alone, so one of the subcommands must be given. The
		// picocli prints this error with the usage help and returns the exit code 2.

		if (!args.hasSubcommand()) {
			throw new ParameterException(args.commandSpec().commandLine(), "Missing required subcommand");
		}

		// The journal command runs as a service, so it waits until the Log Receiver is available
		// (e.g. when the NAS starts later than the service). Other commands are run by the user,
		// so they fail at once.

		final var subcommand = args
			.subcommand()
			.commandSpec()
			.userObject();

		final var isDryRun = subcommand instanceof journal command && command.isDryRun;
		final var shouldWaitForLogReceiver = subcommand instanceof journal && !isDryRun;

		try {
			init(shouldWaitForLogReceiver, isDryRun);
		} catch (IOException e) {
			error(this, "Initialization failed", e);
			return -1;
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return -1;
		}

		return LAST_CMD.execute(args);
	}

	/**
	 * Find the Log Receiver address and the local addresses of this device, which need a connection
	 * to the Log Receiver. When the Log Receiver is not available, either fail at once, or try
	 * again after a delay, which is doubled after each failure, up to 60 seconds. The address is
	 * resolved again in each attempt, because also the DNS can be not available yet. The error is
	 * thrown also when the local MAC address cannot be detected, because waiting does not help in
	 * this case. In the dry run, the Log Receiver is not connected, so it does not have to be
	 * available.
	 *
	 * @param shouldWaitForLogReceiver wait until the Log Receiver is available
	 * @param isDryRun do not connect to the Log Receiver
	 * @throws IOException when the initialization failed
	 * @throws InterruptedException when the thread is interrupted while waiting
	 */
	private void init(final boolean shouldWaitForLogReceiver, final boolean isDryRun) throws IOException, InterruptedException {

		var failures = 0;
		var delay = LogReceiverConnection.FIRST_RETRY_DELAY;

		while (true) {
			try {
				quLogSocketAddress = getQuLogRemoteAddress(optHost, optPort);
				source = getLocalAddressesFor(optSourceName, quLogSocketAddress, isDryRun);
				break;
			} catch (MacAddressDetectionException e) {
				throw e; // the MAC address does not appear later, so do not wait
			} catch (IOException e) {
				if (!shouldWaitForLogReceiver) {
					throw e;
				}
				if (failures == 0) {
					error(this, "Log Receiver is not available, waiting until it is back", e);
				}
				failures++;
			}

			Thread.sleep(delay);

			delay = LogReceiverConnection.nextRetryDelay(delay);
		}

		if (failures > 0) {
			warn(this, "Log Receiver is available again after " + failures + " failed attempts");
		}
	}

	@Command(
		name = "journal",
		version = qulog.VERSION,
		header = "Filter and forward Journal logs to QuLog Center.",
		sortOptions = false,
		descriptionHeading = "%nDescription:%n%n",
		description = """
			Consume JSON-formatted Journal log entries from STDIN stream, push them to rules
			script to be filtered and categorized, and send filtered log entries with proper
			structured data to the QuLog Center Log Receiver. Log entries that did not match
			any rule are silently ignored. If the rules file is being modified while command
			is running working, the rules are being reloaded and applied to next log entries
			automatically. When a JSON entry from Journal output cannot be parsed due to any
			reason, it is silently skipped.
			--------------------------------------------------------------------------------%n""",
		defaultValueProvider = ConfigFileDefaultValueProvider.class)
	static class journal implements Runnable {

		private static final JsonFactory JSON_FACTORY = new JsonFactory();
		private static final UserIdMapper USER_ID_MAPPER = new UserIdMapper();

		/**
		 * The systemd unit of the qulog service (see systemd/qulog.service).
		 */
		static final String OWN_UNIT = "qulog.service";

		/**
		 * The application and category of the internal events about problems of qulog itself.
		 */
		static final String INTERNAL_APPLICATION = "qulog";
		static final String INTERNAL_CATEGORY = "qulog Errors";

		/**
		 * The message type of the internal event about a too long journal entry.
		 */
		static final String TYPE_ENTRY_TOO_LONG = "qulog-entry-too-long";

		/**
		 * The message type of the internal event about rules which cannot be reloaded.
		 */
		static final String TYPE_RULES_RELOAD_FAILED = "qulog-rules-reload-failed";

		/**
		 * The message type of the internal event about rules which cannot be loaded at the start.
		 */
		static final String TYPE_RULES_LOAD_FAILED = "qulog-rules-load-failed";

		/**
		 * The message type of the internal event about the Log Receiver which is available again
		 * after it was not available when a log entry was sent.
		 */
		static final String TYPE_LOG_RECEIVER_BACK = "qulog-log-receiver-back";

		/**
		 * The message type of the internal event about journal entries which cannot be processed,
		 * usually because of an exception in the rules.
		 */
		static final String TYPE_ENTRY_FAILED = "qulog-entry-failed";

		/**
		 * The message type of the internal event about the rules result which is not an object
		 * or null (e.g. an array or a string).
		 */
		static final String TYPE_RULES_RESULT_INVALID = "qulog-rules-result-invalid";

		/**
		 * The message type of the internal event about an unknown log level in the rules result.
		 */
		static final String TYPE_UNKNOWN_LEVEL = "qulog-unknown-level";

		/**
		 * The message type of the internal event about the journal cursor which cannot be saved.
		 */
		static final String TYPE_CURSOR_SAVE_FAILED = "qulog-cursor-save-failed";

		/**
		 * Limit the internal events about problems which happen for each matching journal entry
		 * (e.g. an error in the rules), so the problems are counted between the events.
		 */
		private final RepeatedEventLimiter entryFailures = new RepeatedEventLimiter(RepeatedEventLimiter.DEFAULT_INTERVAL);
		private final RepeatedEventLimiter invalidResults = new RepeatedEventLimiter(RepeatedEventLimiter.DEFAULT_INTERVAL);
		private final RepeatedEventLimiter unknownLevels = new RepeatedEventLimiter(RepeatedEventLimiter.DEFAULT_INTERVAL);
		private final RepeatedEventLimiter cursorFailures = new RepeatedEventLimiter(RepeatedEventLimiter.DEFAULT_INTERVAL);

		@ParentCommand
		private qulog parent;

		@Option(
			order = 10,
			names = { "-r", "--rules" },
			paramLabel = "<file-path>",
			required = true,
			description = """
				Path to JS file with filter function. This file can
				be in any directory as long as the path is correct.
				The JS file must define no-argument function called
				a 'filter'. This function will be invoked to filter
				every journal log entry from STDIN. It's mandatory.%n""")
		private Path rulesFilePath;

		@Option(
			order = 11,
			names = { "--user" },
			paramLabel = "<name>",
			description = """
				Optional user name to be used for every entry we do
				send to the Log Receiver. When this option is used,
				all the events received with QuLog Center will show
				this user name instead of the actual user name from
				the journal log entry. It has precedence over names
				derived from rules execution.%n""")
		private String optUserName;

		@Option(
			order = 12,
			names = { "--application" },
			paramLabel = "<name>",
			description = """
				Optional application name to use for every log that
				is being send to the Log Receiver. When this option
				is set, all the events received by the QuLog Center
				will be reported from this application name instead
				of an actual application from journal log entry. It
				has precedence over application names obtained from
				rules execution.%n""")
		private String optApplicationName;

		@Option(
			order = 13,
			names = { "--category" },
			paramLabel = "<name>",
			description = """
				Optional category name to use for every log entries
				sent to the Log Receiver. When this option is used,
				all the events received by the QuLog Center will be
				reported with this category name, instead of a name
				from rules execution.%n""")
		private String optCategoryName;

		@Option(
			order = 14,
			names = { "--level" },
			paramLabel = "<level>",
			description = """
				Optional log level to be used for all the logs that
				are being send to the Log Receiver. This option has
				a precedence over value returned by rules. Possible
				values are: ${COMPLETION-CANDIDATES}.%n""",
			converter = LogLevelConverter.class,
			completionCandidates = LogLevelCandidates.class)
		private LogLevel optLogLevel;

		@Option(
			order = 15,
			names = { "--cursor-file" },
			paramLabel = "<file-path>",
			description = """
				Optional path to a file, in which the cursor of the
				last processed journal entry is stored. Use it with
				the --after-cursor option of journalctl to continue
				after a restart, without any duplicated or lost log
				entries (see systemd/qulog-start.sh).%n""")
		private Path cursorFilePath;

		@Option(
			order = 16,
			names = { "--dry-run" },
			description = """
				Test mode. Read the journal entries and apply the
				rules, but print the syslog frames to STDOUT and do
				not send them to the Log Receiver. Use it to check
				the rules with the real journal entries. The Log
				Receiver is not connected, and the cursor file is
				not changed.%n""")
		private boolean isDryRun;

		@Override
		public void run() {

			JournalLine line;

			try (
				final var rules = loadRules();
				final var connection = createConnection();
				final var cursor = createCursor();
				final var stdin = new JournalLineReader(System.in, JournalLineReader.MAX_LINE_LENGTH)) {

				parent.log(this, "Loaded rules file " + rulesFilePath);

				while ((line = stdin.readLine()) != null) {

					reloadRules(rules, connection);

					if (line.isTooLong()) {
						skipTooLongLine(connection, cursor, line);
					} else {
						processLine(rules, connection, cursor, line);
					}

					sendRepeatedEvents(connection);
				}
			} catch (IOException e) {
				throw new RuntimeException(e);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt(); // stopped while waiting for the Log Receiver
			}
		}

		/**
		 * Load the rules file at the start. When the rules cannot be loaded (e.g. a syntax error
		 * or no 'filter' function), the journal command stops, and an internal error event is
		 * sent to QuLog Center first, because the service which does not start is not visible
		 * there otherwise. systemd starts the service again at most a few times, so only a few
		 * events are sent.
		 *
		 * @return The loaded rules.
		 * @throws IOException when the rules file cannot be read
		 */
		private Rules loadRules() throws IOException {
			try {
				return new Rules(rulesFilePath);
			} catch (final IOException | RuntimeException e) {
				sendRulesLoadFailedEvent(e);
				throw e;
			}
		}

		/**
		 * Send the internal event about rules which cannot be loaded at the start. The init
		 * checked that the Log Receiver is available, so the event is sent once, without waiting.
		 * When it cannot be sent, a warning is printed, and the command stops as usual.
		 *
		 * @param e the error of the rules
		 */
		private void sendRulesLoadFailedEvent(final Exception e) {

			final var datetime = getEventDateTime();
			final var eventMessage = "Failed to load rules file " + rulesFilePath + ": " + e.getMessage();
			final var entry = createInternalEvent(LogLevel.ERROR, TYPE_RULES_LOAD_FAILED, datetime, eventMessage);

			if (isDryRun) {
				print(entry);
			} else {
				try (final var connection = createConnection()) {
					connection.send(entry);
				} catch (final IOException sendError) {
					parent.warn(this, "Failed to send event about rules file which cannot be loaded: " + sendError.getMessage());
				}
			}
		}

		/**
		 * Process one journal line: apply the rules, send the log entry when the rules return it,
		 * and remember the cursor of the processed journal entry.
		 *
		 * @param rules the filtering rules
		 * @param connection the connection to the Log Receiver, null in the dry run
		 * @param cursor the journal cursor, can be null
		 * @param line the journal line
		 */
		private void processLine(final Rules rules, final LogReceiverConnection connection, final JournalCursor cursor, final JournalLine line) throws InterruptedException {

			final var json = parse(line.text());
			final var entry = toLogEntry(rules, json);

			if (entry != null) {
				send(connection, entry);
			}

			updateCursor(cursor, json);
		}

		/**
		 * Send the log entry to the Log Receiver, or print it in the dry run.
		 */
		private void send(final LogReceiverConnection connection, final LogEntry entry) throws InterruptedException {
			if (isDryRun) {
				print(entry);
			} else {
				deliver(connection, entry);
			}
		}

		/**
		 * Skip the journal entry which is too long. A warning is printed to the journal, and an
		 * internal error event is sent to QuLog Center, because the warning of the service is
		 * not sent from the journal (see {@link #isOwnEntry(Map)}). The cursor and the time of the
		 * entry are read from the beginning of the line, so the entry is not read again after a
		 * restart, and the event has the time of the skipped entry.
		 *
		 * @param connection the connection to the Log Receiver, null in the dry run
		 * @param cursor the journal cursor, can be null
		 * @param line the beginning of the too long line
		 */
		private void skipTooLongLine(final LogReceiverConnection connection, final JournalCursor cursor, final JournalLine line) throws InterruptedException {

			final var fields = getTooLongLineFields(line.text());
			final var program = Optional
				.ofNullable(fields.get("SYSLOG_IDENTIFIER"))
				.or(() -> Optional.ofNullable(fields.get("_COMM")))
				.map(name -> " from " + name)
				.orElse("");
			final var message = "Journal entry" + program + " with " + line.length() + " characters is longer than " + JournalLineReader.MAX_LINE_LENGTH + ", skipping entry";

			parent.warn(this, message);

			final var entry = createInternalEvent(LogLevel.ERROR, TYPE_ENTRY_TOO_LONG, getEventDateTime(fields), message);

			send(connection, entry);
			updateCursor(cursor, fields);
		}

		/**
		 * Read the fields which are needed for the internal event from the beginning of a too long
		 * line, which is not a whole JSON object. journalctl writes __CURSOR and
		 * __REALTIME_TIMESTAMP first, and the other fields only when they are in the beginning.
		 *
		 * @param prefix the beginning of the too long line
		 * @return The found field values.
		 */
		static Map<String, Object> getTooLongLineFields(final String prefix) {

			final var fields = new HashMap<String, Object>();

			for (final var name : List.of("__CURSOR", "__REALTIME_TIMESTAMP", "SYSLOG_IDENTIFIER", "_COMM")) {

				final var matcher = Pattern
					.compile("\"" + name + "\"\\s*:\\s*\"([^\"\\\\]*)\"")
					.matcher(prefix);

				if (matcher.find()) {
					fields.put(name, matcher.group(1));
				}
			}

			final var timestamp = fields.get("__REALTIME_TIMESTAMP");

			if (timestamp != null && !timestamp.toString().matches("\\d{1,18}")) {
				fields.remove("__REALTIME_TIMESTAMP"); // a damaged time is not used, the current time is
			}

			return fields;
		}

		/**
		 * Create the internal event about a problem of qulog itself. It does not go through the
		 * rules, and it has a fixed application, category and message type, so the events can be
		 * flagged or notified in QuLog Center.
		 *
		 * @param level the log level
		 * @param messageType the type of the problem
		 * @param datetime the time of the event
		 * @param message the description of the problem
		 * @return The log entry of the internal event.
		 */
		private LogEntry createInternalEvent(final LogLevel level, final String messageType, final OffsetDateTime datetime, final String message) {

			final var source = parent.source;
			final var application = new LogApplication(INTERNAL_APPLICATION, INTERNAL_APPLICATION);
			final var category = new LogCategory(INTERNAL_CATEGORY);
			final var user = System.getProperty("user.name");
			final var sd = new LogStructuredData(source, application, category, user, messageType);

			return new LogEntry(level, datetime, source, application, sd, message, messageType);
		}

		/**
		 * Create the log entry from the journal entry. An error in one journal entry (e.g. in the
		 * rules) must not stop the journal command, so it is printed and the entry is skipped.
		 *
		 * @param rules the filtering rules
		 * @param json the journal entry, null when it was not valid JSON
		 * @return The log entry, or null when the journal entry is skipped.
		 */
		private LogEntry toLogEntry(final Rules rules, final Map<String, Object> json) {
			try {
				return createLogEntry(rules, json);
			} catch (Exception e) {
				parent.error(this, "Failed to process journal entry", e);
				entryFailures.add(String.valueOf(e.getMessage()));
				return null;
			}
		}

		/**
		 * Send the internal events about the problems which happen for each matching journal entry
		 * (e.g. an error in the rules), when the limiters allow it. The first problem is sent at
		 * once. The next problems are counted, and sent in one event at most once per interval,
		 * with the last one. The check is done after each journal entry, so the counted problems
		 * are sent also when no new problem comes.
		 *
		 * @param connection the connection to the Log Receiver, null in the dry run
		 */
		private void sendRepeatedEvents(final LogReceiverConnection connection) throws InterruptedException {
			sendRepeatedEvent(connection, entryFailures, LogLevel.ERROR, TYPE_ENTRY_FAILED,
				"Failed to process journal entry",
				"Failed to process %s journal entries");
			sendRepeatedEvent(connection, invalidResults, LogLevel.WARNING, TYPE_RULES_RESULT_INVALID,
				"Rules returned unexpected result, skipping entry",
				"Rules returned unexpected result for %s journal entries");
			sendRepeatedEvent(connection, unknownLevels, LogLevel.WARNING, TYPE_UNKNOWN_LEVEL,
				"Unknown log level in rules result, the journal priority is used",
				"Unknown log level in rules result for %s journal entries");
			sendRepeatedEvent(connection, cursorFailures, LogLevel.WARNING, TYPE_CURSOR_SAVE_FAILED,
				"Failed to save journal cursor, some journal entries can be sent twice after a restart",
				"Failed to save journal cursor %s times");
		}

		/**
		 * Send the internal event about the counted problems, when the limiter allows it.
		 *
		 * @param connection the connection to the Log Receiver, null in the dry run
		 * @param limiter the limiter which counts the problems
		 * @param level the log level of the event
		 * @param messageType the type of the problem
		 * @param singleText the description of one problem
		 * @param manyText the description of many problems, with the count in %s
		 */
		private void sendRepeatedEvent(final LogReceiverConnection connection, final RepeatedEventLimiter limiter, final LogLevel level, final String messageType, final String singleText, final String manyText) throws InterruptedException {

			final var report = limiter.poll(Instant.now());

			if (report.isPresent()) {

				final var datetime = getEventDateTime();
				final var message = report
					.get()
					.toMessage(singleText, manyText);
				final var entry = createInternalEvent(level, messageType, datetime, message);

				send(connection, entry);
			}
		}

		/**
		 * @return The connection to the Log Receiver, or null in the dry run.
		 */
		private LogReceiverConnection createConnection() {

			if (isDryRun) {
				return null; // the dry run does not send the log entries
			}

			return new LogReceiverConnection(parent.quLogSocketAddress);
		}

		/**
		 * @return The journal cursor, or null when there is no cursor file or in the dry run.
		 */
		private JournalCursor createCursor() {

			if (cursorFilePath == null) {
				return null; // the cursor is not saved
			}

			if (isDryRun) {
				return null; // the dry run does not change the cursor file
			}

			return new JournalCursor(cursorFilePath);
		}

		/**
		 * Print the syslog frame of the log entry, in the dry run.
		 */
		private void print(final LogEntry entry) {

			final var out = parent.spec.commandLine().getOut();

			out.print(entry);
			out.flush();
		}

		/**
		 * Load the rules file again when it was modified. When the new rules cannot be loaded (e.g.
		 * a syntax error or no 'filter' function), the previous rules are used until the file is
		 * modified again. The error is printed once, and an internal error event is sent to QuLog
		 * Center, because a change of the rules which does not work is not visible otherwise.
		 *
		 * @param rules the filtering rules
		 * @param connection the connection to the Log Receiver, null in the dry run
		 */
		private void reloadRules(final Rules rules, final LogReceiverConnection connection) throws InterruptedException {
			try {
				if (rules.reloadIfModified()) {
					parent.log(this, "Reloaded rules file " + rulesFilePath);
				}
			} catch (final Exception e) {

				final var message = "Failed to reload rules file " + rulesFilePath + ", the previous rules are used";

				parent.error(this, message, e);

				final var datetime = getEventDateTime();
				final var eventMessage = message + ": " + e.getMessage();
				final var entry = createInternalEvent(LogLevel.ERROR, TYPE_RULES_RELOAD_FAILED, datetime, eventMessage);

				send(connection, entry);
			}
		}

		/**
		 * Send the log entry and wait until it is delivered, also when the Log Receiver is not
		 * available for a long time. The next journal entries are not read while waiting, so they
		 * are not lost, and the cursor is not moved after the entry which is not delivered yet.
		 */
		private void deliver(final LogReceiverConnection connection, final LogEntry entry) throws InterruptedException {

			parent.log(this, () -> "Sending syslog payload: " + entry.toLogString());

			final var startTime = Instant.now();
			final var failures = connection.sendUntilDelivered(entry, this::logLogReceiverNotAvailable);

			if (failures > 0) {

				final var outage = Duration.between(startTime, Instant.now());
				final var outageText = qulog.formatDuration(outage);
				final var message = "Log Receiver is available again after " + outageText + ", log entry delivered after " + failures + " failed attempts";

				parent.warn(this, message);

				sendLogReceiverBackEvent(connection, message);
			}
		}

		/**
		 * Send the internal warning event about the Log Receiver which is available again. Log
		 * entries cannot be sent while the Log Receiver is not available, so the event shows the
		 * gap in the logs in QuLog Center. When the Log Receiver is not available again, the
		 * event waits the same as a log entry, but no other event is sent about it.
		 *
		 * @param connection the connection to the Log Receiver
		 * @param message the description of the outage
		 */
		private void sendLogReceiverBackEvent(final LogReceiverConnection connection, final String message) throws InterruptedException {

			final var datetime = getEventDateTime();
			final var event = createInternalEvent(LogLevel.WARNING, TYPE_LOG_RECEIVER_BACK, datetime, message);

			parent.log(this, () -> "Sending syslog payload: " + event.toLogString());

			connection.sendUntilDelivered(event, this::logLogReceiverNotAvailable);
		}

		private void logLogReceiverNotAvailable(final IOException e) {
			parent.error(this, "Log Receiver is not available, waiting until it is back", e);
		}

		private LogEntry createLogEntry(final Rules rules, final Map<String, Object> json) throws IOException {

			final var message = getJournalLogMessage(json);

			if (message == null) {
				return null;
			}

			if (isOwnEntry(json)) {
				return null; // warnings of qulog itself must not go back to the rules
			}

			final var result = rules.filter(json);

			if (result.isNull()) {
				result
					.getUnexpectedType()
					.ifPresent(this::warnInvalidResult);
				return null; // no action
			}

			final var resultApplication = getApplication(json, result);
			final var resultCategory = getCategory(result);
			final var resultMessage = getMessage(message, result);

			final var datetime = getEventDateTime(json);
			final var processName = getProcessName(json);
			final var processId = getProcessId(json);
			final var userName = getUserName(json, result);
			final var logLevel = getLogLevel(json, result);

			final var source = parent.source;
			final var application = new LogApplication(resultApplication, processName, processId);
			final var category = new LogCategory(resultCategory);
			final var messageType = getMessageType(result, application, category);

			final var sd = new LogStructuredData(source, application, category, userName, messageType);
			return new LogEntry(logLevel, datetime, source, application, sd, resultMessage, messageType);
		}

		/**
		 * Remember the cursor of the processed journal entry, when the cursor file is configured.
		 * The entry is processed also when it failed or did not match the rules, so the cursor is
		 * updated in these cases too. The entry which was sent is always delivered before this
		 * call.
		 *
		 * @param cursor the journal cursor, null when the cursor file is not configured
		 * @param json the processed journal entry, null when it was not valid JSON
		 */
		private void updateCursor(final JournalCursor cursor, final Map<String, Object> json) {

			if (cursor == null || json == null) {
				return;
			}

			final var value = json.get("__CURSOR");

			if (value == null) {
				return;
			}

			try {
				cursor.update(value.toString());
			} catch (final IOException e) {
				parent.error(this, "Failed to save journal cursor to " + cursorFilePath, e);
				cursorFailures.add(e.toString());
			}
		}

		/**
		 * Get the message from the rules result, or the message of the journal entry when the rules
		 * give no message. The message can be empty, which RFC 5424 allows.
		 *
		 * @param journalMessage the trimmed message of the journal entry
		 * @param result the rules result
		 * @return The trimmed message.
		 */
		private static String getMessage(final String journalMessage, final RulesResult result) {
			return getMember(result, "message")
				.or(() -> getMember(result, "msg"))
				.or(() -> getMember(result, "m"))
				.map(String::trim)
				.filter(not(String::isEmpty))
				.orElse(journalMessage);
		}

		/**
		 * Get the message type from the rules result, or the default message type of the
		 * application and category. The message type is the MSGID of RFC 5424, which identifies the
		 * type of the message, and QuLog Center stores it as message_id. It has the name "type" in
		 * the rules and the options, so that it is not mistaken for a unique ID of one message. The
		 * same kind of event must have the same message type, because QuLog Center uses it for the
		 * event flags and the grouping by message.
		 *
		 * @param result the rules result
		 * @param application the log application
		 * @param category the log category
		 * @return The message type, at most 32 printable US-ASCII characters.
		 */
		private static String getMessageType(final RulesResult result, final LogApplication application, final LogCategory category) {
			return getMember(result, "messageType")
				.or(() -> getMember(result, "typ"))
				.or(() -> getMember(result, "t"))
				.map(String::trim)
				.filter(not(String::isEmpty))
				.map(LogEntry::toMessageType)
				.orElseGet(() -> LogEntry.getDefaultMessageType(application, category));
		}

		/**
		 * Check that the journal entry comes from the qulog service itself. The service writes its
		 * warnings and errors to the journal, which it also reads. Without this check, its own
		 * messages would be sent as usual log entries, and a warning which comes for each entry
		 * (e.g. about a wrong rules result) would create a new entry, which creates a new warning,
		 * without end.
		 *
		 * @param json the journal entry
		 * @return True when the entry comes from the qulog service.
		 */
		static boolean isOwnEntry(final Map<String, Object> json) {
			return OWN_UNIT.equals(json.get("_SYSTEMD_UNIT"));
		}

		private static String getJournalLogMessage(final Map<String, Object> json) {
			return Optional.ofNullable(json)
				.map(map -> map.get("MESSAGE"))
				.map(Object::toString)
				.map(String::trim)
				.orElse(null);
		}

		private String getApplication(final Map<String, Object> json, final RulesResult result) {
			return Optional.ofNullable(optApplicationName)
				.or(() -> getApplicationFromResult(result))
				.or(() -> getApplicationFromJournalSyslogIdentifier(json))
				.or(() -> getApplicationFromJournalComm(json))
				.orElse("Unknown");
		}

		private static Optional<String> getApplicationFromResult(final RulesResult result) {
			return getMember(result, "application")
				.or(() -> getMember(result, "app"))
				.or(() -> getMember(result, "a"))
				.map(String::trim)
				.filter(not(String::isEmpty));
		}

		private static Optional<String> getApplicationFromJournalSyslogIdentifier(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("SYSLOG_IDENTIFIER"))
				.map(Object::toString);
		}

		private static Optional<String> getApplicationFromJournalComm(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("_COMM"))
				.map(Object::toString);
		}

		private String getCategory(final RulesResult result) {
			return Optional.ofNullable(optCategoryName)
				.or(() -> getCategoryFromResult(result))
				.orElse("General Events");
		}

		private static Optional<String> getCategoryFromResult(final RulesResult result) {
			return getMember(result, "category")
				.or(() -> getMember(result, "cat"))
				.or(() -> getMember(result, "c"))
				.map(String::trim)
				.filter(not(String::isEmpty));
		}

		private LogLevel getLogLevel(final Map<String, Object> json, final RulesResult result) {
			return Optional.ofNullable(optLogLevel)
				.or(() -> getLogLevelFromResult(result))
				.or(() -> getLogLevelFromJournalPriority(json))
				.orElse(LogLevel.INFO);
		}

		/**
		 * Get the log level from the rules result. A blank level is ignored, the same as a missing
		 * one. An unknown level is a mistake in the rules, but it must not drop the journal entry,
		 * so it is ignored too, with a warning.
		 *
		 * @param result the rules result
		 * @return The log level, or empty when the rules give no valid level.
		 */
		private Optional<LogLevel> getLogLevelFromResult(final RulesResult result) {

			final var name = getMember(result, "level")
				.or(() -> getMember(result, "lvl"))
				.or(() -> getMember(result, "l"))
				.map(String::trim)
				.filter(not(String::isEmpty));

			final var level = name.flatMap(LogLevel::fromName);

			if (name.isPresent() && level.isEmpty()) {
				parent.warn(this, "Unknown log level '" + name.get() + "' in rules result, the journal priority is used");
				unknownLevels.add(name.get());
			}

			return level;
		}

		/**
		 * @param type the type of the rules result, which is not an object or null
		 */
		private void warnInvalidResult(final String type) {
			parent.warn(this, "Rules returned " + type + " instead of object or null, skipping entry");
			invalidResults.add(type);
		}

		private static Optional<LogLevel> getLogLevelFromJournalPriority(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("PRIORITY"))
				.map(Object::toString)
				.map(Integer::parseInt)
				.map(prio -> switch (prio) {
					case 0, 1, 2, 3 -> LogLevel.ERROR;
					case 4, 5 -> LogLevel.WARNING;
					case 6, 7 -> LogLevel.INFO;
					default -> null;
				});
		}

		private static Optional<String> getMember(final RulesResult result, final String member) {
			return result.getString(member);
		}

		/**
		 * Parse the journal entry from JSON. Journal writes field values which are not valid UTF-8
		 * text (e.g. binary data) as arrays of byte numbers. Such values are decoded to text, so
		 * the rules and the message can use them as other text fields.
		 *
		 * @param line the journal entry in JSON format
		 * @return The journal entry fields, or null when the JSON cannot be parsed.
		 */
		static Map<String, Object> parse(final String line) {

			final var json = readJson(line);

			if (json == null) {
				return null; // bad json
			}

			for (final var field : json.entrySet()) {
				field.setValue(decodeIfByteArray(field.getValue()));
			}

			return json;
		}

		private static Map<String, Object> readJson(final String line) {
			try (final var parser = JSON_FACTORY.createParser(ObjectReadContext.empty(), line)) {

				final var token = parser.nextToken();

				if (token != JsonToken.START_OBJECT) {
					return null; // the journal entry must be a JSON object
				}

				final var json = readObject(parser);

				if (parser.nextToken() != null) {
					return null; // more data after the JSON object
				}

				return json;

			} catch (Exception e) {
				return null; // silently ignore all parsing errors
			}
		}

		/**
		 * Read the JSON object, when the parser is at its start token.
		 *
		 * @param parser the JSON parser
		 * @return The object fields, in the same order as in the JSON.
		 */
		private static Map<String, Object> readObject(final JsonParser parser) {

			final var object = new LinkedHashMap<String, Object>();

			while (parser.nextToken() == JsonToken.PROPERTY_NAME) {

				final var name = parser.currentName();
				final var token = parser.nextToken();
				final var value = readValue(parser, token);

				object.put(name, value);
			}

			return object;
		}

		/**
		 * Read the JSON array, when the parser is at its start token.
		 *
		 * @param parser the JSON parser
		 * @return The array items.
		 */
		private static List<Object> readArray(final JsonParser parser) {

			final var array = new ArrayList<Object>();

			for (var tok = parser.nextToken(); tok != END_ARRAY; tok = parser.nextToken()) {
				final var value = readValue(parser, tok);
				array.add(value);
			}

			return array;
		}

		/**
		 * Read the JSON value which starts with the given token: objects to maps, arrays to lists,
		 * and strings, numbers and booleans to the same Java values.
		 *
		 * @param parser the JSON parser
		 * @param token the current token
		 * @return The value, or null for the JSON null.
		 */
		private static Object readValue(final JsonParser parser, final JsonToken token) {
			return switch (token) {
				case START_OBJECT -> readObject(parser);
				case START_ARRAY -> readArray(parser);
				case VALUE_STRING -> parser.getString();
				case VALUE_NUMBER_INT, VALUE_NUMBER_FLOAT -> parser.getNumberValue();
				case VALUE_TRUE -> Boolean.TRUE;
				case VALUE_FALSE -> Boolean.FALSE;
				case VALUE_NULL -> null; // the JSON null
				default -> throw new IllegalStateException("Unexpected JSON token " + token);
			};
		}

		/**
		 * Decode the value to text when it is an array of byte numbers, see {@link #parse(String)}.
		 *
		 * @param value the journal field value
		 * @return The decoded text, or the same value when it is not an array of byte numbers.
		 */
		private static Object decodeIfByteArray(final Object value) {
			if (value instanceof List<?> list && isByteArray(list)) {
				return decodeBytes(list);
			} else {
				return value;
			}
		}

		private static boolean isByteArray(final List<?> list) {
			return list.size() > 0 && containsOnlyNumbers(list);
		}

		private static boolean containsOnlyNumbers(final List<?> list) {
			return list
				.stream()
				.allMatch(journal::isNumber);
		}

		private static boolean isNumber(final Object item) {
			return item instanceof Number;
		}

		/**
		 * Decode the byte numbers to UTF-8 text. Invalid UTF-8 sequences are replaced with the
		 * U+FFFD replacement character.
		 *
		 * @param numbers the byte numbers
		 * @return The decoded text.
		 */
		private static String decodeBytes(final List<?> numbers) {

			final var bytes = new byte[numbers.size()];

			for (int i = 0; i < bytes.length; i++) {
				bytes[i] = ((Number) numbers.get(i)).byteValue();
			}

			return new String(bytes, UTF_8);
		}

		private static String getProcessName(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("_COMM"))
				.map(Object::toString)
				.orElse("unknown");
		}

		/**
		 * Get the process ID of the _PID field. The value is used only when it is a number, so a
		 * damaged value does not stop the processing of the journal entry.
		 *
		 * @param json the journal entry
		 * @return The process ID, or 0 when it is missing or not valid.
		 */
		private static long getProcessId(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("_PID"))
				.map(Object::toString)
				.map(String::trim)
				.filter(journal::isValidProcessId)
				.map(Long::parseLong)
				.orElse(0L);
		}

		/**
		 * Check that the process ID is a number which can be read as long, so at most 18 digits are
		 * accepted.
		 *
		 * @param pid the process ID from the journal entry
		 * @return True when the process ID is a valid number.
		 */
		static boolean isValidProcessId(final String pid) {
			return pid.matches("\\d{1,18}");
		}

		private String getUserName(final Map<String, Object> json, final RulesResult result) {
			return Optional.ofNullable(optUserName)
				.or(() -> getUserNameFromResult(result))
				.or(() -> getUserNameFromUserId(json))
				.or(() -> getUserNameFromUid(json))
				.orElse("unknown");
		}

		private static Optional<String> getUserNameFromResult(final RulesResult result) {
			return getMember(result, "user")
				.or(() -> getMember(result, "usr"))
				.or(() -> getMember(result, "u"))
				.map(String::trim)
				.filter(not(String::isEmpty));
		}

		private static Optional<String> getUserNameFromUserId(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("USER_ID"))
				.map(Object::toString);
		}

		/**
		 * Get the user name of the _UID field. The value is used only when it is a number, so a
		 * damaged value does not stop the processing of the journal entry. Linux user IDs can be
		 * larger than the int range, so they are read as long.
		 */
		private static Optional<String> getUserNameFromUid(final Map<String, Object> json) {
			return Optional
				.ofNullable(json.get("_UID"))
				.map(Object::toString)
				.map(String::trim)
				.filter(journal::isValidUserId)
				.map(Long::parseLong)
				.map(USER_ID_MAPPER::getUserName);
		}

		/**
		 * Check that the user ID is a number which can be read as long. Linux user IDs are not
		 * negative and can be larger than the int range, so at most 18 digits are accepted.
		 *
		 * @param uid the user ID from the journal entry
		 * @return True when the user ID is a valid number.
		 */
		static boolean isValidUserId(final String uid) {
			return uid.matches("\\d{1,18}");
		}
	}

	@Command(
		name = "test",
		version = qulog.VERSION,
		sortOptions = false,
		header = "Send test log entry to QuLog Center.",
		description = "Send test log entry to QuLog Center.")
	static class test implements Runnable {

		@ParentCommand
		private qulog parent;

		@Option(
			order = 10,
			names = { "-a", "--application" },
			required = true,
			paramLabel = "<name>",
			description = """
				Application name the log comes from, e.g. "Drupal",
				"Portainer", "systemd", etc.""")
		private String optApplicationName;

		@Option(
			order = 11,
			names = { "-n", "--process-name" },
			required = true,
			paramLabel = "<name>",
			description = """
				Process name the log comes from, e.g. "drupal.php",
				"portainer.sh", "systemd", etc.""")
		private String optProcessName;

		@Option(
			order = 12,
			names = { "-c", "--category" },
			required = true,
			paramLabel = "<name>",
			description = """
				Name of the event group or category, e.g. "Sudo
				Events", "Firewall Events", etc.""")
		private String optCategoryName;

		@Option(
			order = 13,
			names = { "-l", "--level" },
			defaultValue = "INFO",
			description = "Log level: ${COMPLETION-CANDIDATES}.",
			paramLabel = "<level>",
			converter = LogLevelConverter.class,
			completionCandidates = LogLevelCandidates.class)
		private LogLevel optLogLevel;

		@Option(
			order = 14,
			names = { "-t", "--message-type" },
			paramLabel = "<type>",
			description = """
				Optional type of the message, at most 32 ASCII
				characters. This is the MSGID from
				RFC 5424, which identifies the type of message,
				not one message, so it is called type here. Use
				the same value for the same kind of event, since
				QuLog Center uses it for event flags and to group
				the logs by message. When it is not given, it is
				created from the application and category names.""")
		private String optMessageType;

		@Parameters(index = "0", description = "Log message to send")
		private String parMessage;

		@Override
		public void run() {

			final var level = optLogLevel;
			final var datetime = getEventDateTime();
			final var source = parent.source;
			final var application = new LogApplication(optApplicationName, optProcessName);
			final var category = new LogCategory(optCategoryName);
			final var messageType = getMessageType(application, category);
			final var user = System.getProperty("user.name");

			final var sd = new LogStructuredData(source, application, category, user, messageType);
			final var entry = new LogEntry(level, datetime, source, application, sd, parMessage, messageType);

			try (final var connection = new LogReceiverConnection(parent.quLogSocketAddress)) {
				parent.send(entry, connection);
			} catch (IOException e) {
				throw new RuntimeException(e);
			}

			parent.log(this, () -> "Sending log entry: " + entry.toLogString());
			parent.log(this, "From: " + source.name() + " " + source.hostname() + "/" + source.ip() + " (" + source.mac() + ")");
			parent.log(this, "To: " + parent.quLogSocketAddress);
		}

		/**
		 * Get the message type (the MSGID of RFC 5424) from the --message-type option, or the
		 * default message type of the application and category when the option is not given.
		 *
		 * @param application the log application
		 * @param category the log category
		 * @return The message type, at most 32 printable US-ASCII characters.
		 */
		private String getMessageType(final LogApplication application, final LogCategory category) {
			return Optional
				.ofNullable(optMessageType)
				.map(LogEntry::toMessageType)
				.orElseGet(() -> LogEntry.getDefaultMessageType(application, category));
		}
	}

	static class UserIdMapper {

		private final Map<Long, String> uidToUserMap = new HashMap<>();

		public String getUserName(final long uid) {
			return uidToUserMap.computeIfAbsent(uid, this::lookupUserName);
		}

		/**
		 * Get the user name of the user ID with the 'id -un' command. The error output of the
		 * command is discarded, so an error message is never used as the user name. When the user
		 * does not exist, or the command cannot run, the user name is "unknown".
		 */
		private String lookupUserName(final long uid) {

			final var pb = new ProcessBuilder("id", "-un", Long.toString(uid))
				.redirectError(ProcessBuilder.Redirect.DISCARD);

			try {

				final var process = pb.start();
				final var line = readFirstLine(process);
				final var exitCode = process.waitFor();

				if (exitCode != 0 || line == null || line.isBlank()) {
					return "unknown"; // the user does not exist
				}

				return line.trim();

			} catch (IOException e) {
				return "unknown"; // the id command cannot run
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return "unknown"; // stopped while waiting for the id command
			}
		}

		/**
		 * @param process the started process
		 * @return The first line of the process output, or null when the output is empty.
		 */
		private static String readFirstLine(final Process process) throws IOException {
			try (final var reader = reader(process.getInputStream())) {
				return reader.readLine();
			}
		}
	}

	/**
	 * Close the resource and ignore the error on close. Use it only when the resource is not used
	 * any more, so the error does not change anything. Null resource is ignored.
	 *
	 * @param closeable the resource to close, can be null
	 */
	static void closeSilently(final AutoCloseable closeable) {

		if (closeable == null) {
			return;
		}

		try {
			closeable.close();
		} catch (Exception e) {
			// the resource is not used any more, so the error on close does not change anything
		}
	}

	static BufferedReader reader(final InputStream is) {
		return new BufferedReader(new InputStreamReader(is, UTF_8));
	}

	void send(final LogEntry entry, final LogReceiverConnection connection) throws IOException {
		log(this, () -> "Sending syslog payload: " + entry.toLogString());
		connection.send(entry);
	}

	private LogSource getLocalAddressesFor(final String name, final InetSocketAddress remote, final boolean isDryRun) throws IOException {

		final var local = isDryRun
			? getLocalAddressWithoutConnection(remote)
			: getLocalAddressWithConnection(remote);

		final var ip = getLocalIpAddressFrom(local);

		// Detect hostname and MAC only when they are not given in options. The MAC detection
		// fails on interfaces without hardware address (e.g. loopback), so the --mac option must
		// skip it.

		final var hostname = optHostname != null
			? optHostname
			: getLocalHostname();

		final var mac = optMacAddress != null
			? optMacAddress
			: getLocalMacAddressFrom(local);

		return new LogSource(name, ip, mac, hostname);
	}

	/**
	 * Get the local address of the TCP connection to the Log Receiver.
	 *
	 * @param remote the Log Receiver address
	 * @return The local address of the connection.
	 */
	private static InetAddress getLocalAddressWithConnection(final InetSocketAddress remote) throws IOException {
		try (final var socket = new Socket()) {

			socket.connect(remote, LogReceiverConnection.CONNECT_TIMEOUT_MS);

			final var local = socket.getLocalAddress();

			return local;
		}
	}

	/**
	 * Get the local address which the system uses to send data to the Log Receiver, without a
	 * connection to it. The connect of the UDP socket only selects the network route and does not
	 * send any data, so the Log Receiver does not have to be available.
	 *
	 * @param remote the Log Receiver address
	 * @return The local address of the network route to the Log Receiver.
	 */
	private static InetAddress getLocalAddressWithoutConnection(final InetSocketAddress remote) throws IOException {
		if (remote.isUnresolved()) {
			throw new UnknownHostException(remote.getHostString());
		}

		try (final var socket = new DatagramSocket()) {

			socket.connect(remote);

			final var local = socket.getLocalAddress();

			return local;
		}
	}

	static InetSocketAddress getQuLogRemoteAddress(final String host, final int port) {
		return new InetSocketAddress(host, port);
	}

	static String getLocalIpAddressFrom(final InetAddress local) throws IOException {
		return local.getHostAddress();
	}

	static String getLocalMacAddressFrom(final InetAddress local) throws SocketException {

		// Some interfaces have no hardware address, e.g. loopback or VPN tunnels.

		final var mac = Optional
			.ofNullable(getByInetAddress(local)) // eth0, wlan0, etc
			.map(qulog::getHardwareAddress)
			.orElseThrow(() -> new MacAddressDetectionException(local.getHostAddress()));

		return IntStream
			.range(0, mac.length)
			.mapToObj(i -> String.format("%02X", mac[i]))
			.collect(joining(":"));
	}

	/**
	 * Get the hardware (MAC) address of the network interface. Some interfaces have no hardware
	 * address (e.g. loopback or VPN tunnels), and sometimes the address cannot be read because of
	 * an I/O error. In both cases null is returned.
	 *
	 * @param iface the network interface
	 * @return The hardware address, or null when address cannot be read.
	 */
	static byte[] getHardwareAddress(final NetworkInterface iface) {
		try {
			return iface.getHardwareAddress();
		} catch (SocketException e) {
			// The caller only needs to know that there is no MAC address. It reports the error
			// with a hint to use the --mac option, so the reason of the I/O error is not needed.
			return null;
		}
	}

	static String getLocalHostname() throws FileNotFoundException, IOException {
		try (final var reader = new BufferedReader(new FileReader(HOSTNAME_FILE))) {
			return reader.readLine(); // only line in file
		}
	}

	static String getShortId(final String string) {

		final var crc = new CRC32();

		crc.update(string.getBytes());

		final var value = crc.getValue();
		final var base36 = Long.toString(value, 36);

		return base36.length() > 10 ? base36.substring(0, 10) : base36;
	}

	static OffsetDateTime getEventDateTime(final Map<String, Object> json) {

		// The realtime timestamp from journal is in microseconds epoch time. When it is
		// not present (e.g. in test command), the current time is used instead.

		final var instant = Optional
			.ofNullable(json.get("__REALTIME_TIMESTAMP"))
			.map(Object::toString)
			.map(Long::parseLong)
			.map(micros -> Instant.EPOCH.plus(micros, MICROS))
			.orElseGet(Instant::now);

		// QuLog Center does not accept fractions of second, so truncate to seconds. The
		// local zone is used so the offset is correct for the event instant (incl. DST).

		return OffsetDateTime
			.ofInstant(instant, ZoneId.systemDefault())
			.truncatedTo(SECONDS);
	}

	void log(final Object caller, final String message) {
		log(caller, () -> message);
	}

	/**
	 * Print the message in the verbose mode. The message is created only in the verbose mode, so an
	 * expensive message (e.g. the whole syslog frame) costs nothing when it is not printed.
	 *
	 * @param caller the object which prints the message
	 * @param message the supplier of the message
	 */
	void log(final Object caller, final Supplier<String> message) {

		if (!optVerbose) {
			return;
		}

		final var date = VERBOSE_DATE_FORMAT.format(LocalDateTime.now());
		final var clazz = caller.getClass().getSimpleName();
		final var out = spec.commandLine().getOut();

		out.println(date + " [" + clazz + "] " + message.get());
		out.flush();
	}

	/**
	 * Print the warning to the command line error stream.
	 */
	void warn(final Object caller, final String message) {

		final var date = VERBOSE_DATE_FORMAT.format(LocalDateTime.now());
		final var clazz = caller.getClass().getSimpleName();
		final var err = spec.commandLine().getErr();

		err.println(date + " [" + clazz + "] " + message);
		err.flush();
	}

	/**
	 * Print the error to the command line error stream. The stack trace is printed only in the
	 * verbose mode.
	 */
	void error(final Object caller, final String message, final Exception e) {

		final var date = VERBOSE_DATE_FORMAT.format(LocalDateTime.now());
		final var clazz = caller.getClass().getSimpleName();
		final var err = spec.commandLine().getErr();

		err.println(date + " [" + clazz + "] " + message + ": " + e.getMessage());

		if (optVerbose) {
			e.printStackTrace(err);
		}

		err.flush();
	}

	/**
	 * Format the duration for people, e.g. "1 h 2 min 5 s". The parts which are zero at the
	 * beginning are not shown, and the milliseconds are ignored.
	 *
	 * @param duration the duration
	 * @return The formatted duration.
	 */
	static String formatDuration(final Duration duration) {

		final var hours = duration.toHours();
		final var minutes = duration.toMinutesPart();
		final var seconds = duration.toSecondsPart();
		final var text = new StringJoiner(" ");

		if (hours > 0) {
			text.add(hours + " h");
		}

		if (hours > 0 || minutes > 0) {
			text.add(minutes + " min");
		}

		text.add(seconds + " s");

		return text.toString();
	}

	static OffsetDateTime getEventDateTime() {
		return getEventDateTime(emptyMap());
	}
}

record LogSource(
	String name,
	String ip,
	String mac,
	String hostname) {

	LogSource {
		mac = mac.toLowerCase();
	}
}

record LogApplication(
	String name,
	String id,
	String procName,
	long procId) {

	private static final String ID_PREFIX = "QLSA-";

	LogApplication(final String name, final String procName) {
		this(name, procName, ProcessHandle.current().pid());
	}

	LogApplication(final String name, final String procName, final long procId) {
		this(name, ID_PREFIX + qulog.getShortId(name), procName, procId);
	}
}

record LogCategory(
	String name,
	String id) {

	private static final String ID_PREFIX = "QLSC-";

	LogCategory(final String name) {
		this(name, ID_PREFIX + qulog.getShortId(name));
	}
}

/**
 * Structured Data (SD) in Syslog message as per RFC 5424 and QuLog Center requirements. Note that
 * the SD ID is always "qulog@event" and it's not compliant with RFC 5424 Section 6.3.2. which
 * requires that SD ID contains a valid enterprise number after "@". QuLog Center seems to ignore
 * this requirement and uses "event" instead of o valid number.
 * 
 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.3
 */
record LogStructuredData(
	LogSource source,
	LogApplication application,
	LogCategory category,
	String user,
	String messageType) {

	@Override
	public String toString() {

		final var params = List.of(
			param("ip", source.ip()),
			param("mac", source.mac()),
			param("user", user),
			param("source", source.name()),
			param("computer", source.hostname()),
			param("application", application.name()),
			param("application_id", application.id()),
			param("category", category.name()),
			param("category_id", category.id()),
			param("message_id", messageType), // QuLog Center keeps the message type in message_id
			param("extra_data", ""),
			param("client_id", ""),
			param("client_app", ""),
			param("client_agent", ""));

		return "[qulog@event " + String.join(" ", params) + "]";
	}

	/**
	 * Create the SD parameter in the form name="value", with the escaped value.
	 *
	 * @param name the parameter name
	 * @param value the parameter value
	 * @return The SD parameter.
	 */
	static String param(final String name, final String value) {
		return name + "=\"" + escape(value) + "\"";
	}

	/**
	 * Escape the characters which RFC 5424 does not allow in SD parameter values: double quote,
	 * backslash and closing bracket. Each of them gets a backslash before it.
	 *
	 * @param value the parameter value
	 * @return The escaped parameter value.
	 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.3.3
	 */
	static String escape(final String value) {
		return value
			.replace("\\", "\\\\")
			.replace("\"", "\\\"")
			.replace("]", "\\]");
	}
}

record LogEntry(
	int pri,
	int version,
	OffsetDateTime datetime,
	String hostname,
	String applicationName,
	String processName,
	long processId,
	String message,
	String messageType,
	LogStructuredData sd) {

	static final int VERSION = 1;

	/**
	 * Maximum lengths of the syslog header fields, as defined in the ABNF of RFC 5424 section
	 * 6.2.4: HOSTNAME = NILVALUE / 1*255PRINTUSASCII.
	 */
	static final int MAX_HOSTNAME_LENGTH = 255;

	/**
	 * Maximum lengths of the syslog header fields, as defined in the ABNF of RFC 5424 section
	 * 6.2.5: APP-NAME = NILVALUE / 1*48PRINTUSASCII.
	 */
	static final int MAX_APP_NAME_LENGTH = 48;

	/**
	 * Maximum length of the message type. It is sent in the MSGID header field, which RFC 5424
	 * section 6.2.7 defines as the type of the message, with at most 32 characters (MSGID =
	 * NILVALUE / 1*32PRINTUSASCII), and in the message_id SD parameter, which QuLog Center stores
	 * in a column with 32 ASCII characters.
	 */
	static final int MAX_MESSAGE_TYPE_LENGTH = 32;

	private static final String MESSAGE_TYPE_PREFIX = "QLSM-";

	/**
	 * Explicit RFC 5424 timestamp format. Do not use {@link OffsetDateTime#toString()} because it
	 * omits seconds when they are zero, while RFC 5424 requires them.
	 */
	static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssXXX");

	LogEntry(
		final LogLevel level,
		final OffsetDateTime datetime,
		final LogSource local,
		final LogApplication app,
		final LogStructuredData sd,
		final String msg,
		final String msgId) {

		this(level.pri, VERSION, trunc(datetime), local.hostname(), app.name(),
			app.procName(),
			app.procId(), msg, msgId, sd);
	}

	/**
	 * RFC 5424 allows the timestamp to contain nanoseconds but QuLog Center does not seem to accept
	 * them. Therefore we truncate the datetime to seconds.
	 *
	 * @param datetime the original datetime
	 * @return Truncated datetime without nanos.
	 */
	private static OffsetDateTime trunc(final OffsetDateTime datetime) {
		return datetime.truncatedTo(SECONDS);
	}

	@Override
	public String toString() {

		// The line break at the end is the joiner suffix, so the frame is built once, without
		// copying the joined fields again to append the line break.

		final var frame = new StringJoiner(" ", "", "\n")
			.add("<" + pri + ">" + version)
			.add(TIMESTAMP_FORMAT.format(datetime))
			.add(toHeaderField(hostname, MAX_HOSTNAME_LENGTH))
			.add(toHeaderField(processName, MAX_APP_NAME_LENGTH))
			.add(Long.toString(processId))
			.add(messageType)
			.add(sd.toString());

		// RFC 5424 makes the message optional (HEADER SP STRUCTURED-DATA [SP MSG]), so an empty
		// message is sent without the space before it.

		if (!message.isEmpty()) {
			frame.add(toSingleLine(message));
		}

		return frame.toString();
	}

	/**
	 * Make the value valid for the syslog header field. RFC 5424 allows only printable US-ASCII
	 * characters without spaces (codes 33 to 126) in the HOSTNAME and APP-NAME fields, and limits
	 * their length. A space in the value would move the next header fields, so the Log Receiver
	 * cannot read the structured data and the log entry is lost. Other characters are replaced with
	 * the underscore, the value is cut to the maximum length, and the empty value is replaced with
	 * "-" (the NILVALUE).
	 *
	 * @param value the header field value
	 * @param maxLength the maximum length of the header field
	 * @return The valid header field value.
	 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6
	 */
	static String toHeaderField(final String value, final int maxLength) {

		if (value == null || value.isEmpty()) {
			return "-";
		}

		final var field = new StringBuilder();
		final var codePoints = value
			.codePoints()
			.limit(maxLength)
			.toArray();

		for (final int codePoint : codePoints) {
			field.append(isPrintableUsAscii(codePoint) ? (char) codePoint : '_');
		}

		return field.toString();
	}

	private static boolean isPrintableUsAscii(final int codePoint) {
		return codePoint >= 33 && codePoint <= 126;
	}

	/**
	 * Make the message type valid for the MSGID header field and the QuLog Center database: only
	 * printable US-ASCII characters (others are replaced with the underscore), at most 32 of them.
	 *
	 * @param messageType the message type
	 * @return The valid message type.
	 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.7
	 */
	static String toMessageType(final String messageType) {
		return toHeaderField(messageType, MAX_MESSAGE_TYPE_LENGTH);
	}

	/**
	 * Create the message type of the application and category, which is the same for all events
	 * with this application and category, in the same form as the application and category IDs.
	 *
	 * @param application the log application
	 * @param category the log category
	 * @return The message type, for example "QLSM-1x2y3z".
	 */
	static String getDefaultMessageType(final LogApplication application, final LogCategory category) {
		return MESSAGE_TYPE_PREFIX + qulog.getShortId(application.name() + "\n" + category.name());
	}

	/**
	 * @return The syslog frame without the line break at the end, for the verbose log.
	 */
	String toLogString() {
		return toString().stripTrailing();
	}

	/**
	 * Replace line breaks with spaces. The Log Receiver reads syslog frames from TCP stream line by
	 * line, so a line break in the message ends the frame too early, and the rest of the message is
	 * lost or read as a broken frame.
	 *
	 * @param message the log message
	 * @return The message in one line.
	 */
	static String toSingleLine(final String message) {
		return message
			.replace("\r\n", " ")
			.replace('\n', ' ')
			.replace('\r', ' ');
	}
}

class LogLevelConverter implements ITypeConverter<LogLevel> {

	@Override
	public LogLevel convert(final String value) {
		return Optional.ofNullable(value)
			.map(String::trim)
			.map(String::toUpperCase)
			.map(LogLevel::valueOf)
			.orElseThrow(() -> new IllegalArgumentException("Invalid log level: " + value));
	}
}

/**
 * The log facility numerical codes as per RFC 5424. The facility code ranges between 0 and 23.
 * QuLog Center Log Receiver accepts all facility codes, because it filters log entries only by the
 * severity level (see {@link LogSeverity}). It also does not store the facility, so it is not
 * visible in QuLog Center. Only the "user-level" facility is used, because the sent log entries
 * come from user applications.
 * 
 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.1
 */
enum LogFacility {

	USER_LEVEL(1);

	final int code;

	LogFacility(final int code) {
		this.code = code;
	}
}

/**
 * The log severity levels as per RFC 5424. The severity code ranges from 0 (Emergency) to 7
 * (Debug). Unfortunately, QuLog Center Log Receiver supports only Informational (6), Warning (4)
 * and Error (3) levels. All log entries with a different severity level are silently discarded and
 * will not appear in QuLog Center (rsyslog rule in /etc/config/qulog/rsyslog.conf on the NAS).
 * 
 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.1
 */
enum LogSeverity {

	INFORMATIONAL(6),
	WARNING(4),
	ERROR(3);

	final int code;

	LogSeverity(final int code) {
		this.code = code;
	}
}

/**
 * Internal log levels combining facility and severity as per RFC 5424. This is used to compute the
 * final PRI value in the syslog message.
 * 
 * @see https://datatracker.ietf.org/doc/html/rfc5424#section-6.2.1
 */
enum LogLevel {

	INFO(LogFacility.USER_LEVEL, LogSeverity.INFORMATIONAL),
	WARNING(LogFacility.USER_LEVEL, LogSeverity.WARNING),
	ERROR(LogFacility.USER_LEVEL, LogSeverity.ERROR);

	final int pri;

	LogLevel(final LogFacility facility, final LogSeverity severity) {
		final var fac = facility.code;
		final var sev = severity.code;
		this.pri = fac * 8 + sev;
	}

	/**
	 * Find the log level by its name, case insensitive.
	 *
	 * @param name the log level name, e.g. "warning"
	 * @return The log level, or empty when there is no level with this name.
	 */
	static Optional<LogLevel> fromName(final String name) {
		return Arrays
			.stream(values())
			.filter(level -> level.name().equalsIgnoreCase(name))
			.findFirst();
	}
}

/**
 * Used by picocli to list log level candidates in CLI.
 */
@SuppressWarnings("serial")
class LogLevelCandidates extends ArrayList<String> {
	LogLevelCandidates() {
		super(Arrays
			.stream(LogLevel.values())
			.map(Enum::name)
			.toList());
	}
}

/**
 * Thrown when the MAC address of the network interface cannot be detected, e.g. because the
 * interface has no hardware address (loopback, VPN tunnel). The message suggests to use the --mac
 * option.
 */
@SuppressWarnings("serial")
class MacAddressDetectionException extends SocketException {

	/**
	 * @param address the IP address of the network interface
	 */
	MacAddressDetectionException(final String address) {
		super("""
			Cannot detect MAC address of the network interface with address %s. Use \
			the --mac option to set it.""".formatted(address));
	}
}

/**
 * One line read from the journal: the journal entry, or only the beginning of the line when it is
 * longer than the maximum length.
 *
 * @param text the line without the line break, or its beginning when the line is too long
 * @param length the number of characters of the whole line
 * @param isTooLong true when the line is too long and only its beginning is kept
 */
record JournalLine(String text, long length, boolean isTooLong) {}

/**
 * Limits the internal events about a problem which can happen very often (e.g. an error in the
 * rules, which happens for each matching journal entry). The first occurrence is reported at once.
 * The next occurrences are counted, and reported together at most once per interval, with the
 * message of the last one.
 */
class RepeatedEventLimiter {

	static final Duration DEFAULT_INTERVAL = Duration.ofMinutes(5);

	/**
	 * The occurrences which are reported in one event.
	 *
	 * @param count the number of occurrences
	 * @param period the time since the previous event, null for the first event
	 * @param lastMessage the message of the last occurrence
	 */
	record Report(int count, Duration period, String lastMessage) {

		/**
		 * @param singleText the text for one occurrence
		 * @param manyText the format for many occurrences, with the count in %s
		 * @return The message of the event.
		 */
		String toMessage(final String singleText, final String manyText) {

			if (count == 1) {
				return singleText + ": " + lastMessage;
			}

			final var countText = manyText.formatted(count);
			final var periodText = Optional
				.ofNullable(period)
				.map(value -> " in the last " + qulog.formatDuration(value))
				.orElse("");

			return countText + periodText + ", the last one: " + lastMessage;
		}
	}

	private final Duration interval;
	private Instant lastEventTime;
	private int count;
	private String lastMessage;

	RepeatedEventLimiter(final Duration interval) {
		this.interval = interval;
	}

	/**
	 * Count the occurrence of the problem.
	 *
	 * @param message the description of the occurrence
	 */
	void add(final String message) {
		count++;
		lastMessage = message;
	}

	/**
	 * Get the occurrences to report now. They are reported when there is at least one, and the
	 * interval passed since the previous event, or there was no event yet.
	 *
	 * @param now the current time
	 * @return The occurrences to report, or empty when there is nothing to report now.
	 */
	Optional<Report> poll(final Instant now) {

		if (count == 0) {
			return Optional.empty(); // nothing happened since the previous event
		}

		final var period = Optional
			.ofNullable(lastEventTime)
			.map(time -> Duration.between(time, now))
			.orElse(null);

		if (period != null && period.compareTo(interval) < 0) {
			return Optional.empty(); // too early for the next event
		}

		final var report = new Report(count, period, lastMessage);

		count = 0;
		lastEventTime = now;

		return Optional.of(report);
	}
}

/**
 * Reads the journal entries line by line, the same as {@link BufferedReader#readLine()}, but keeps
 * at most the given number of characters of one line in memory. A longer line (e.g. an entry with
 * a very large field) is read to its end, but only its beginning is kept, so it cannot use all the
 * heap and stop the journal command with an OutOfMemoryError. journalctl writes the __CURSOR and
 * __REALTIME_TIMESTAMP fields first, so they are in the beginning of the line. Lines end with a
 * line feed, and a carriage return before it is removed.
 */
class JournalLineReader implements AutoCloseable {

	/**
	 * Maximum number of characters of one journal entry. journalctl writes fields longer than 4096
	 * bytes as null (without the --all option), so a usual entry is much shorter.
	 */
	static final int MAX_LINE_LENGTH = 1024 * 1024;

	/**
	 * Number of characters which are kept from the beginning of a too long line.
	 */
	static final int TOO_LONG_LINE_PREFIX_LENGTH = 1024;

	private final Reader reader;
	private final int maxLength;
	private final char[] buffer = new char[8192];
	private int position;
	private int limit;

	/**
	 * @param input the journal entries, one per line, in UTF-8
	 * @param maxLength the maximum number of characters of one line
	 */
	JournalLineReader(final InputStream input, final int maxLength) {
		this(new InputStreamReader(input, UTF_8), maxLength);
	}

	/**
	 * @param reader the journal entries, one per line
	 * @param maxLength the maximum number of characters of one line
	 */
	JournalLineReader(final Reader reader, final int maxLength) {
		this.reader = reader;
		this.maxLength = maxLength;
	}

	/**
	 * Read the next line. For a too long line, only its beginning is returned.
	 *
	 * @return The line, or null at the end of input.
	 */
	JournalLine readLine() throws IOException {

		final var line = new StringBuilder();
		var length = 0L;
		var hasData = false;

		while (true) {

			if (position == limit && !fill()) {
				break; // end of input
			}

			hasData = true;

			final var start = position;

			while (position < limit && buffer[position] != '\n') {
				position++;
			}

			final var count = position - start;

			length += count;

			if (length <= maxLength) {
				line.append(buffer, start, count);
			} else {
				keepPrefix(line, start, count);
			}

			if (position < limit) {
				position++; // the line feed
				return toJournalLine(line, length);
			}
		}

		if (!hasData) {
			return null; // nothing more to read
		}

		return toJournalLine(line, length);
	}

	/**
	 * Cut the line to the prefix length, or add the read characters up to the prefix length.
	 */
	private void keepPrefix(final StringBuilder line, final int start, final int count) {

		if (line.length() > TOO_LONG_LINE_PREFIX_LENGTH) {
			line.setLength(TOO_LONG_LINE_PREFIX_LENGTH);
		}

		final var free = TOO_LONG_LINE_PREFIX_LENGTH - line.length();

		if (free > 0) {
			line.append(buffer, start, Math.min(free, count));
		}
	}

	private JournalLine toJournalLine(final StringBuilder line, final long length) {

		if (length > maxLength) {
			return new JournalLine(line.toString(), length, true);
		}

		final var lineLength = line.length();

		if (lineLength > 0 && line.charAt(lineLength - 1) == '\r') {
			line.setLength(lineLength - 1);
		}

		return new JournalLine(line.toString(), length, false);
	}

	/**
	 * @return True when more characters were read, false at the end of input.
	 */
	private boolean fill() throws IOException {

		final var count = reader.read(buffer);

		if (count <= 0) {
			return false;
		}

		position = 0;
		limit = count;

		return true;
	}

	@Override
	public void close() throws IOException {
		reader.close();
	}
}

/**
 * Cursor of the last processed journal entry, saved in a file, so the journal command can continue
 * after a restart (see systemd/qulog-start.sh). The cursor is kept in memory and saved at most once
 * per save interval, when it was changed, and when the journal command stops (also on SIGTERM from
 * systemd). This way the file is not written for each journal entry, which is important on devices
 * with SD cards, like Raspberry Pi. After a hard kill, the saved cursor can be a few seconds old,
 * so a few journal entries can be sent again, but none is lost.
 */
class JournalCursor implements AutoCloseable {

	static final Duration DEFAULT_SAVE_INTERVAL = Duration.ofSeconds(5);

	private final Path file;
	private final Duration saveInterval;
	private final Thread shutdownHook = new Thread(this::saveOrPrintError, "journal-cursor");

	private String cursor;
	private String savedCursor;
	private Instant lastSaveTime = Instant.EPOCH;

	JournalCursor(final Path file) {
		this(file, DEFAULT_SAVE_INTERVAL);
	}

	JournalCursor(final Path file, final Duration saveInterval) {

		this.file = file;
		this.saveInterval = saveInterval;

		Runtime
			.getRuntime()
			.addShutdownHook(shutdownHook);
	}

	/**
	 * Remember the cursor and save it when the save interval passed since the last save.
	 *
	 * @param cursor the cursor of the processed journal entry
	 * @throws IOException when the cursor cannot be saved
	 */
	synchronized void update(final String cursor) throws IOException {

		this.cursor = cursor;

		final var isSaveTime = Duration
			.between(lastSaveTime, Instant.now())
			.compareTo(saveInterval) >= 0;

		if (isSaveTime) {
			save();
		}
	}

	/**
	 * Save the cursor when it was changed since the last save. The file is replaced atomically, so
	 * it never contains a partially written cursor, even when the process is killed during the
	 * write.
	 *
	 * @throws IOException when the cursor cannot be saved
	 */
	synchronized void save() throws IOException {

		if (cursor == null || cursor.equals(savedCursor)) {
			return;
		}

		final var tmpFile = file.resolveSibling(file.getFileName() + ".tmp");

		Files.writeString(tmpFile, cursor);
		Files.move(tmpFile, file, REPLACE_EXISTING, ATOMIC_MOVE);

		savedCursor = cursor;
		lastSaveTime = Instant.now();
	}

	/**
	 * Save the cursor at the end, when the error cannot be passed to the caller (in the shutdown
	 * hook), or must not stop the journal command (in {@link #close()}), so it is printed.
	 */
	private void saveOrPrintError() {
		try {
			save();
		} catch (IOException e) {
			System.err.println("Failed to save journal cursor to " + file + ": " + e.getMessage());
		}
	}

	@Override
	public void close() {

		saveOrPrintError();

		try {
			Runtime
				.getRuntime()
				.removeShutdownHook(shutdownHook);
		} catch (IllegalStateException e) {
			// the JVM is shutting down, so the hook saves the cursor anyway
		}
	}
}

/**
 * Connection to the QuLog Center Log Receiver, which stays open for many syslog frames. The Log
 * Receiver (rsyslog with the imtcp module) reads frames from one connection line by line, so we can
 * send all events with a single connection.
 *
 * <p>
 * The connection is opened again when it was closed by the Log Receiver (e.g. after restart), or
 * when it was not used for a long time. A connection which was not used for a long time can be
 * broken without any notice (e.g. after the NAS power loss), and a write to it does not fail, so
 * the frame is lost.
 */
class LogReceiverConnection implements AutoCloseable {

	static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofSeconds(60);

	static final int CONNECT_TIMEOUT_MS = 3000;

	/**
	 * The first attempt can fail when the connection was broken after the last check, and the
	 * second attempt uses a new connection.
	 */
	private static final int MAX_DELIVERY_ATTEMPTS = 2;

	/**
	 * Delays between the attempts in {@link #sendUntilDelivered(LogEntry, Consumer)}.
	 */
	static final Duration FIRST_RETRY_DELAY = Duration.ofSeconds(1);
	static final Duration MAX_RETRY_DELAY = Duration.ofSeconds(60);

	private final InetSocketAddress address;
	private final Duration idleTimeout;

	private SocketChannel channel;
	private Instant lastUseTime;

	LogReceiverConnection(final InetSocketAddress address) {
		this(address, DEFAULT_IDLE_TIMEOUT);
	}

	LogReceiverConnection(final InetSocketAddress address, final Duration idleTimeout) {
		this.address = address;
		this.idleTimeout = idleTimeout;
	}

	/**
	 * Send the log entry to the Log Receiver. Open the connection when it is not open yet.
	 *
	 * @param entry the log entry
	 * @return True when any bytes were sent.
	 * @throws IOException when the entry cannot be sent
	 */
	boolean send(final LogEntry entry) throws IOException {

		final var data = entry.toString().getBytes(UTF_8);

		IOException failure = null;
		int attempt = 0;

		do {
			attempt++;
			try {
				return write(data) > 0;
			} catch (IOException e) {
				close();
				failure = e;
			}
		} while (attempt < MAX_DELIVERY_ATTEMPTS);

		throw failure;
	}

	/**
	 * Send the log entry and wait until it is delivered. When the Log Receiver is not available
	 * (e.g. the NAS is restarted), try again after a delay, which is doubled after each failure, up
	 * to {@link #MAX_RETRY_DELAY}. The caller is blocked while waiting, so it does not read the
	 * next journal entries, and they wait in the journal instead of the memory. The first error is
	 * passed to the given callback, so the caller can report that the Log Receiver is not
	 * available.
	 *
	 * @param entry the log entry
	 * @param onFirstFailure the callback for the first error
	 * @return The number of failed attempts before the entry was delivered.
	 * @throws InterruptedException when the thread is interrupted
	 */
	int sendUntilDelivered(final LogEntry entry, final Consumer<IOException> onFirstFailure) throws InterruptedException {

		var failures = 0;
		var delay = FIRST_RETRY_DELAY;

		while (true) {
			try {
				send(entry);
				return failures;
			} catch (IOException e) {
				if (failures == 0) {
					onFirstFailure.accept(e);
				}
				failures++;
			}

			Thread.sleep(delay);

			delay = nextRetryDelay(delay);
		}
	}

	/**
	 * @param delay the current delay between the attempts
	 * @return The doubled delay, at most {@link #MAX_RETRY_DELAY}.
	 */
	static Duration nextRetryDelay(final Duration delay) {

		final var doubled = delay.multipliedBy(2);

		return doubled.compareTo(MAX_RETRY_DELAY) > 0 ? MAX_RETRY_DELAY : doubled;
	}

	/**
	 * Write the data to the connection. Open the connection when it is not open yet.
	 *
	 * @param data the data to write
	 * @return The number of written bytes.
	 * @throws IOException when the data cannot be written
	 */
	private int write(final byte[] data) throws IOException {

		final var openChannel = getOpenChannel();
		final var buffer = ByteBuffer.wrap(data);

		var written = 0;

		while (buffer.hasRemaining()) {
			written += openChannel.write(buffer);
		}

		lastUseTime = Instant.now();

		return written;
	}

	private SocketChannel getOpenChannel() throws IOException {

		final var isReconnectRequired = isIdleTooLong() || isClosedByReceiver();

		if (isReconnectRequired) {
			close();
		}

		if (channel == null) {
			channel = SocketChannel.open();
			channel.socket().connect(address, CONNECT_TIMEOUT_MS);
			lastUseTime = Instant.now();
		}

		return channel;
	}

	/**
	 * @return True when the connection is open and was not used for longer than the idle timeout.
	 */
	private boolean isIdleTooLong() {

		if (channel == null) {
			return false; // not connected, so there is nothing to reconnect
		}

		return Duration
			.between(lastUseTime, Instant.now())
			.compareTo(idleTimeout) > 0;
	}

	/**
	 * Behold, the telepathic socket data transfer! This method peeks into the TCP stream without
	 * waiting even a single millisecond and listens for no response from the Log Receiver. It looks
	 * like dark magic, it is a bit tricky, and yet it squeezes 100% out of the TCP protocol.
	 * <p>
	 * Check if the Log Receiver closed the connection. A write to the connection which was closed
	 * by the other side usually does not fail, so the data is lost without any error. The Log
	 * Receiver never sends any data, so the end of stream on read means that the connection is
	 * closed. The read is done in the non-blocking mode, so it returns at once when there is
	 * nothing to read, and the channel is switched back to the blocking mode for writes.
	 *
	 * @return True when the connection is open and was closed by the Log Receiver.
	 */
	private boolean isClosedByReceiver() {

		if (channel == null) {
			return false; // not connected
		}

		try {
			channel.configureBlocking(false);
			try {
				return channel.read(ByteBuffer.allocate(1)) == -1;
			} finally {
				channel.configureBlocking(true);
			}
		} catch (IOException e) {
			return true;
		}
	}

	@Override
	public void close() {
		qulog.closeSilently(channel);
		channel = null;
	}
}

/**
 * Filtering rules from the JS file. The file must define the no-argument 'filter' function, which
 * reads the current journal entry from the '$LOG' variable. The rules run in the Mozilla Rhino
 * engine, in the interpreted mode, which needs less memory than the compiled mode.
 *
 * <p>
 * The rules can only read the journal entry, which is passed as a plain JS object. They cannot use
 * any Java classes, files, processes or network, because the rules file is a script, which can come
 * from anywhere, and it runs with the permissions of the qulog service user.
 *
 * <p>
 * The Rhino context is entered once, when the rules are created, and exited when they are closed,
 * so it is not entered and exited for each journal entry. The context belongs to the thread which
 * created the rules, so the rules can be used only in this thread.
 */
class Rules implements AutoCloseable {

	/**
	 * How often the rules file is checked for changes. The check reads the file attributes, so it
	 * is not done for each journal entry.
	 */
	static final Duration DEFAULT_CHECK_INTERVAL = Duration.ofSeconds(5);

	private final Path file;
	private final Duration checkInterval;
	private long lastModifiedTime;
	private Instant lastCheckTime;
	private final Context context;
	private Scriptable scope;

	Rules(final Path file) throws IOException {
		this(file, DEFAULT_CHECK_INTERVAL);
	}

	Rules(final Path file, final Duration checkInterval) throws IOException {
		this.file = file;
		this.checkInterval = checkInterval;
		this.context = enterContext();

		try {
			load();
		} catch (IOException | RuntimeException e) {
			context.close(); // the rules are not created, so nobody closes them
			throw e;
		}
	}

	/**
	 * Load the rules file again when it was modified since the last load. The file is checked at
	 * most once per check interval, so the changes are applied after a few seconds.
	 *
	 * @return True when the rules file was loaded again.
	 */
	boolean reloadIfModified() throws IOException {

		final var isCheckTime = Duration
			.between(lastCheckTime, Instant.now())
			.compareTo(checkInterval) >= 0;

		if (!isCheckTime) {
			return false;
		}

		lastCheckTime = Instant.now();

		final var modificationTime = getModificationTime();

		if (modificationTime == lastModifiedTime) {
			return false;
		}

		// A file which cannot be loaded is not loaded again until it is modified again, so the
		// same error is not reported at each check.

		lastModifiedTime = modificationTime;

		load();

		return true;
	}

	/**
	 * Run the 'filter' function for the given journal entry.
	 *
	 * @param log the journal entry
	 * @return The value returned from the 'filter' function.
	 */
	RulesResult filter(final Map<String, Object> log) {

		checkThread();

		scope.put("$LOG", scope, new JournalEntryObject(scope, log));

		final var filter = (Function) scope.get("filter", scope);
		final var result = filter.call(context, scope, scope, new Object[0]);

		return new RulesResult(result);
	}

	private void load() throws IOException {

		final var modificationTime = getModificationTime();
		final var script = Files.readString(file);

		checkThread();

		final var newScope = context.initSafeStandardObjects();

		context.evaluateString(newScope, script, file.getFileName().toString(), 1, null);

		final var filter = newScope.get("filter", newScope);

		if (!(filter instanceof Function)) {
			throw new IllegalStateException("The rules file " + file + " has no 'filter' function");
		}

		scope = newScope;
		lastModifiedTime = modificationTime;
		lastCheckTime = Instant.now();
	}

	/**
	 * Enter the Rhino context for the current thread. The safe standard objects and the class
	 * shutter, which allows no Java class, do not let the rules file to use Java. When other rules
	 * in this thread are not closed yet, Rhino enters their context again, which has the same
	 * settings already (the class shutter cannot be set again).
	 */
	private static Context enterContext() {

		final var isNew = Context.getCurrentContext() == null;
		final var context = Context.enter();

		if (isNew) {
			context.setInterpretedMode(true);
			context.setLanguageVersion(Context.VERSION_ECMASCRIPT);
			context.setClassShutter(className -> false);
		}

		return context;
	}

	private void checkThread() {
		if (Context.getCurrentContext() != context) {
			throw new IllegalStateException("Rules can be used only in the thread which created them");
		}
	}

	private long getModificationTime() throws IOException {
		return Files
			.getLastModifiedTime(file)
			.toMillis();
	}

	/**
	 * Exit the Rhino context. It must be called in the thread which created the rules.
	 */
	@Override
	public void close() {
		checkThread();
		context.close();
	}
}

/**
 * The journal entry as a JS object for the rules ($LOG). The fields are not copied to the object
 * when it is created. A field is read from the map and converted to a JS value only when the rules
 * use it, because the rules use only a few of the many journal entry fields. The converted value is
 * kept in the object, so the next read returns the same value. Maps are converted to objects of
 * this class, lists to arrays, and strings, numbers and booleans stay the same. The rules can also
 * add, change and delete the fields, the same as in a usual JS object.
 */
@SuppressWarnings("serial")
class JournalEntryObject extends ScriptableObject {

	private final Map<?, ?> fields;
	/**
	 * The names of the fields which the rules changed or deleted, so they are not read from the
	 * map.
	 */
	private final Set<String> overridden = new HashSet<>();

	/**
	 * @param scope the scope with the standard JS objects
	 * @param fields the journal entry fields
	 */
	JournalEntryObject(final Scriptable scope, final Map<?, ?> fields) {
		super(scope, getObjectPrototype(scope));
		this.fields = fields;
	}

	@Override
	public String getClassName() {
		return "Object";
	}

	@Override
	public Object get(final String name, final Scriptable start) {

		if (super.has(name, start) || !isField(name)) {
			return super.get(name, start);
		}

		final var value = toJs(fields.get(name));

		super.put(name, this, value);

		return value;
	}

	@Override
	public boolean has(final String name, final Scriptable start) {
		return super.has(name, start) || isField(name);
	}

	@Override
	public void put(final String name, final Scriptable start, final Object value) {
		overridden.add(name);
		super.put(name, start, value);
	}

	@Override
	public void delete(final String name) {
		overridden.add(name);
		super.delete(name);
	}

	@Override
	public Object[] getIds() {

		final var ids = new LinkedHashSet<Object>();

		for (final var key : fields.keySet()) {
			final var name = key.toString();
			if (isField(name)) {
				ids.add(name);
			}
		}

		ids.addAll(Arrays.asList(super.getIds()));

		return ids.toArray();
	}

	/**
	 * A field of the map which the rules did not change or delete.
	 */
	private boolean isField(final String name) {
		return !overridden.contains(name) && fields.containsKey(name);
	}

	/**
	 * Convert the journal entry value to a JS value.
	 */
	private Object toJs(final Object value) {

		final var scope = getParentScope();

		if (value instanceof Map<?, ?> map) {
			return new JournalEntryObject(scope, map);
		}

		if (value instanceof List<?> list) {

			final var elements = new Object[list.size()];

			for (int i = 0; i < elements.length; i++) {
				elements[i] = toJs(list.get(i));
			}

			final var context = Context.getCurrentContext();
			final var array = context.newArray(scope, elements);

			return array;
		}

		return value;
	}
}

/**
 * The value returned from the rules 'filter' function: the plain JS object, or null when the
 * journal entry is skipped. The entry is skipped when the function returned null or undefined, and
 * also when it returned a value of other type (e.g. an array, a function or a string), which is a
 * mistake in the rules, so its type is kept for the warning.
 *
 * @param object the returned plain JS object, can be null
 * @param unexpectedType the description of the returned value of unexpected type, can be null
 */
record RulesResult(Scriptable object, String unexpectedType) {

	/**
	 * @param result the value returned from the 'filter' function
	 */
	RulesResult(final Object result) {
		this(toPlainObject(result), getUnexpectedType(result));
	}

	/**
	 * @return The returned value as plain JS object, or null when it is not a plain object.
	 */
	private static Scriptable toPlainObject(final Object result) {
		if (isPlainObject(result)) {
			return (Scriptable) result;
		} else {
			return null; // the journal entry is skipped
		}
	}

	/**
	 * @return The description of the returned value, or null when its type is expected.
	 */
	private static String getUnexpectedType(final Object result) {

		if (result == null || result instanceof Undefined || isPlainObject(result)) {
			return null; // null, undefined and plain objects are expected
		}

		if (result instanceof NativeArray) {
			return "an array";
		}

		if (result instanceof Function) {
			return "a function";
		}

		if (result instanceof Scriptable object) {
			return "a " + object.getClassName() + " object";
		}

		return "a " + ScriptRuntime.typeof(result);
	}

	/**
	 * A plain JS object is created with {} or new Object(), so its class name is "Object".
	 */
	private static boolean isPlainObject(final Object result) {
		return result instanceof Scriptable object
			&& !(result instanceof Function)
			&& "Object".equals(object.getClassName());
	}

	/**
	 * Get the description of the value returned from the 'filter' function, when its type is not
	 * expected (e.g. "an array"). It is empty for null, undefined and plain objects.
	 *
	 * @return The description of the unexpected type, or empty.
	 */
	Optional<String> getUnexpectedType() {
		return Optional.ofNullable(unexpectedType);
	}

	/**
	 * @return True when the journal entry is skipped.
	 */
	boolean isNull() {
		return object == null;
	}

	/**
	 * @param name the property name
	 * @return True when the returned object has the property.
	 */
	boolean hasMember(final String name) {
		return object != null && ScriptableObject.hasProperty(object, name);
	}

	/**
	 * Get the property as a string. Null, undefined and empty values are treated as missing.
	 *
	 * @param name the property name
	 * @return The property value, or empty when it is missing.
	 */
	Optional<String> getString(final String name) {

		if (!hasMember(name)) {
			return Optional.empty();
		}

		final var value = ScriptableObject.getProperty(object, name);

		if (value == null || value instanceof Undefined) {
			return Optional.empty();
		}

		return Optional
			.of(Context.toString(value))
			.filter(not(String::isEmpty));
	}
}

/**
 * Loads default options from config file pointed by <code>qulog.config</code> system property or,
 * when it is not set, by <code>QULOG_CONFIG</code> environment variable. The keys in the file are
 * the long option names without the "--" prefix, e.g. "host = 192.0.2.10". The options given in the
 * command line have precedence over the values from the file.
 */
class ConfigFileDefaultValueProvider implements IDefaultValueProvider {

	private static final String CONFIG_ENV_VAR = "QULOG_CONFIG";
	private static final String CONFIG_PROPERTY = "qulog.config";

	private final Properties props = new Properties();

	/**
	 * Used by picocli. The config file path is read from the qulog.config system property, or from
	 * the QULOG_CONFIG environment variable.
	 */
	ConfigFileDefaultValueProvider() {
		this(System.getProperty(CONFIG_PROPERTY, System.getenv(CONFIG_ENV_VAR)));
	}

	/**
	 * @param path the config file path, can be null or blank when there is no config file
	 */
	ConfigFileDefaultValueProvider(final String path) {

		if (path == null || path.isBlank()) {
			return; // do not load config file
		}

		try (final var fis = new FileInputStream(path)) {
			props.load(fis);
		} catch (IOException ignored) {
			// a missing or unreadable config file gives no default values, and the required
			// options which are not given in the command line are reported by picocli
		}
	}

	@Override
	public String defaultValue(final ArgSpec arg) {

		final var key = getKey(arg).replace("--", "");

		final var value = Optional
			.ofNullable(props.getProperty(key))
			.map(String::trim)
			.orElse(null);

		return value;
	}

	private String getKey(final ArgSpec arg) {
		if (arg instanceof OptionSpec option) {
			return option.longestName();
		} else {
			return arg.paramLabel();
		}
	}
}
