///usr/bin/env jbang "$0" "$@" ; exit $?

// Tests for qulog.java. Run with: jbang qulogTest.java

//SOURCES qulog.java
//DEPS org.junit.jupiter:junit-jupiter:5.11.4
//DEPS org.junit.platform:junit-platform-console-standalone:1.11.4
//DEPS org.assertj:assertj-core:3.27.3

import static org.assertj.core.api.Assertions.assertThat;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.platform.console.ConsoleLauncher;


class qulogTest {

	public static void main(final String... args) {
		ConsoleLauncher.main("execute", "--disable-banner", "--select-class", qulogTest.class.getName());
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
}
