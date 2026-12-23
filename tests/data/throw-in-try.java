/** Expressions that throw without being calls, each alone in a try, and used after it. */
public class ThrowInTry {
    int g;
    static int count;

    static class Other {}

    static void use(Object o) {}

    static int div(int a, int b) {
        int r;
        try {
            r = a / b;
        } catch (ArithmeticException e) {
            return -1;
        }
        return r;
    }

    static int length(int[] a) {
        int r;
        try {
            r = a.length;
        } catch (NullPointerException e) {
            return -1;
        }
        return r + 1;
    }

    static int element(int[] a, int i) {
        int r;
        try {
            r = a[i];
        } catch (RuntimeException e) {
            return -1;
        }
        return r + 1;
    }

    static int field(ThrowInTry a) {
        int r;
        try {
            r = a.g;
        } catch (RuntimeException e) {
            return -1;
        }
        return r + 1;
    }

    static int statik() {
        int r;
        try {
            r = count;
        } catch (Error e) {
            return -1;
        }
        return r + 1;
    }

    static String cast(Object a) {
        String r;
        try {
            r = (String) a;
        } catch (ClassCastException e) {
            return "";
        }
        return r.trim();
    }

    static int[] array(int n) {
        int[] r;
        try {
            r = new int[n];
        } catch (NegativeArraySizeException e) {
            return null;
        }
        use("k");
        return r;
    }

    static boolean instance(Object o) {
        boolean r;
        try {
            r = o instanceof Other;
        } catch (NoClassDefFoundError e) {
            use("missing");
            return false;
        }
        return r;
    }

    static void clazz() {
        Class<?> c;
        try {
            c = Other.class;
        } catch (NoClassDefFoundError e) {
            use("missing");
            return;
        }
        use(c);
    }

    // The value is not used: what runs is the throw.
    static void unused(int a, int b) {
        try {
            int x = a / b;
        } catch (ArithmeticException e) {
            use("zero");
        }
    }

    // The other way round: the handler of the use is not the one of the value.
    static int before(int a, int b) {
        int r = a / b;
        try {
            use("k");
            return Integer.parseInt("4") + r;
        } catch (RuntimeException e) {
            return -1;
        }
    }

    // No clause can see it: the value still goes where it is used.
    static int unseen(int a, int b) throws Exception {
        int r;
        try {
            use("k");
            r = a / b;
        } catch (java.util.NoSuchElementException e) {
            return -1;
        }
        return Integer.bitCount(r);
    }

    // `this` is never null: reading its field throws nothing to keep out.
    int own() {
        int r = g;
        try {
            return Integer.bitCount(r);
        } catch (RuntimeException e) {
            return -1;
        }
    }

    // An initializer can throw another package's Error.
    static int foreign() {
        int r;
        try {
            use("k");
            r = count;
        } catch (java.io.IOError e) {
            return -1;
        }
        return Integer.bitCount(r);
    }

    // Used outside the try and in it: the cast runs once, before both.
    static boolean shared(Object o, Object k) {
        java.util.Set<?> s = (java.util.Set<?>) o;
        if (s.size() != 4) {
            return false;
        }
        try {
            return s.contains(k);
        } catch (NullPointerException e) {
            return false;
        }
    }

    // A call between the cast and its use has its own effect: the cast that
    // may stop it stays ahead of it.
    static int castFirst(Object o) {
        String s = (String) o;
        use("k");
        return s.length();
    }

    // Nor does the operand order of a call move a division past another call,
    // or a call past a division.
    static int divFirst(int a, int b, java.util.Iterator<?> it) {
        int r = a / b;
        return sum(it.hashCode(), r);
    }

    static int divSecond(int a, int b, java.util.Iterator<?> it) {
        int n = it.hashCode();
        int r = a / b;
        return sum(r, n);
    }

    // The quotient is used twice, so it stays a statement of its own.
    static int divTwice(int a, int b, java.util.Iterator<?> it) {
        int n = it.hashCode();
        int r = a / b;
        return sum(n, r) + r;
    }

    static int sum(int a, int b) {
        return a + b;
    }

    // The last value of a loop: the call is made on every turn.
    static Object last(java.util.Iterator<?> it, int n) {
        Object o;
        do {
            o = it.next();
        } while (--n > 0);
        return o;
    }
}
