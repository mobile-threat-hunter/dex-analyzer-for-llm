import java.io.IOException;

/** `synchronized` blocks, one inside another, in a try whose clause sees what they throw. */
public class SynchronizedInTry {
    static Object a, b, c;

    static native void io() throws IOException;

    static native int say(int x);

    static int one() {
        try {
            synchronized (a) {
                io();
            }
            return 1;
        } catch (Exception e) {
            return say(7);
        }
    }

    static int two() {
        try {
            synchronized (a) {
                synchronized (b) {
                    io();
                }
            }
            return 1;
        } catch (Exception e) {
            return say(7);
        }
    }

    static int between() {
        try {
            say(0);
            synchronized (a) {
                say(1);
                synchronized (b) {
                    io();
                }
                say(2);
            }
            return 1;
        } catch (Exception e) {
            return say(7);
        }
    }

    static int three() {
        try {
            synchronized (a) {
                synchronized (b) {
                    synchronized (c) {
                        io();
                    }
                }
            }
            return 1;
        } catch (Exception e) {
            return say(7);
        }
    }

    static int loop() {
        while (true) {
            try {
                synchronized (a) {
                    say(1);
                    synchronized (b) {
                        io();
                    }
                }
                return 1;
            } catch (IOException e) {
                if (say(7) == 0) {
                    continue;
                }
                return 3;
            }
        }
    }
}
