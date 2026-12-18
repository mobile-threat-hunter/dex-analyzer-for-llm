// dexllm#139 / dexllm#141 fixture: jumps that need a label in Java.
public class LabeledJumps {
    static int n() { return 0; }
    static boolean c() { return false; }
    static boolean d() { return false; }
    static boolean e() { return false; }
    static boolean t(int x) { return x > 0; }
    static void a() {}
    static void b() {}
    static void f() {}
    static void g() {}
    static void h() {}
    static void add(int x) {}

    // dexllm#139: the loop exit is inside a switch case.
    static void switchBreak() {
        loop:
        while (true) {
            int v = n();
            switch (v) {
                case 1: a(); break;
                case 2: if (t(v)) break loop; b(); break;
                default: h(); return;
            }
        }
        add(1);
    }

    // dexllm#141: a back edge to the outer loop's header from the inner loop.
    static void outerContinue() {
        outer:
        while (c()) {
            int x = n();
            while (d()) {
                if (t(x)) continue outer;
                a();
            }
            b();
        }
        f();
    }

    // dexllm#141: the same from inside a switch in the inner loop.
    static void outerContinueFromSwitch() {
        outer:
        while (c()) {
            while (d()) {
                switch (n()) {
                    case 1: a(); break;
                    case 2: continue outer;
                    default: b();
                }
                e();
            }
            f();
        }
        g();
    }

    // dexllm#141: two labels, numbered by first use.
    static void threeLevels() {
        first:
        while (c()) {
            second:
            while (d()) {
                while (e()) {
                    if (t(1)) continue first;
                    if (t(2)) continue second;
                    f();
                }
                g();
            }
            h();
        }
        a();
    }

    // dexllm#141: from a do-while body to the enclosing loop.
    static void fromDoWhile() {
        outer:
        while (c()) {
            do {
                if (t(1)) continue outer;
                a();
            } while (d());
            b();
        }
        f();
    }

    // Controls: an innermost continue and a switch-case break stay bare.
    static void bareJumps() {
        while (c()) {
            if (t(1)) { a(); continue; }
            switch (n()) {
                case 1: b(); break;
                default: f();
            }
            g();
        }
        h();
    }
}
