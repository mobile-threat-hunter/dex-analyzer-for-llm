import com.sun.source.util.JavacTask;
import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * The compiler half of javac_gate.py: type-check every unit of {@code index} on its own.
 *
 * <p>One JVM for all of them (a process per method costs a second each). A line of the index is
 * {@code <id>\t<classpath>\t<source file>}; a line of the output is
 * {@code <id>\t<error code>\t<source line>\t<message>}, and {@code <id>\tDONE} when the unit was
 * looked at -- a unit with no DONE was not measured.
 */
public final class JavacGate {
    static final class Unit extends SimpleJavaFileObject {
        final String text;

        Unit(String text) {
            super(URI.create("string:///T__.java"), Kind.SOURCE);
            this.text = text;
        }

        @Override
        public CharSequence getCharContent(boolean ignore) {
            return text;
        }

        @Override
        public boolean isNameCompatible(String name, Kind kind) {
            return true;
        }
    }

    public static void main(String[] args) throws Exception {
        PrintStream out = new PrintStream(args[1], "UTF-8");
        ExecutorService pool = Executors.newFixedThreadPool(Integer.parseInt(args[2]));
        for (String row : Files.readAllLines(Path.of(args[0]))) {
            pool.submit(() -> check(row.split("\t"), out));
        }
        pool.shutdown();
        pool.awaitTermination(1, TimeUnit.DAYS);
        out.close();
    }

    static void check(String[] row, PrintStream out) {
        StringBuilder b = new StringBuilder();
        try {
            JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
            DiagnosticCollector<JavaFileObject> said = new DiagnosticCollector<>();
            try (StandardJavaFileManager files = javac.getStandardFileManager(said, null, null)) {
                List<String> options = new ArrayList<>(List.of(
                        "-proc:none", "-nowarn", "-Xmaxerrs", "100000",
                        "-XDshould-stop.ifError=FLOW", "-sourcepath", "/nonexistent",
                        "-cp", row[1]));
                JavacTask task = (JavacTask) javac.getTask(null, files, said, options, null,
                        List.of(new Unit(Files.readString(Path.of(row[2])))));
                task.analyze();
            }
            for (Diagnostic<? extends JavaFileObject> d : said.getDiagnostics()) {
                if (d.getKind() != Diagnostic.Kind.ERROR) {
                    continue;
                }
                b.append(row[0]).append('\t').append(d.getCode()).append('\t')
                        .append(d.getLineNumber()).append('\t')
                        .append(d.getMessage(null).replaceAll("\\s+", " ")).append('\n');
            }
            b.append(row[0]).append("\tDONE\n");
        } catch (Throwable t) {
            b.append(row[0]).append("\tCRASH\t0\t").append(t.toString().replaceAll("\\s+", " "))
                    .append('\n');
        }
        synchronized (out) {
            out.print(b);
        }
    }
}
