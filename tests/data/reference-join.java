// Values of different types that meet in one register (dexllm#135, dexllm#136).
// The type each is declared with has to hold every value and suit every use.
//
//   javac --release 8 -g:none -d cls reference-join.java
//   d8 --release --min-api 26 --output out cls/*.class

import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;

interface Named {
    String name();
}

class Shape {
    int sides() {
        return 0;
    }
}

class Square extends Shape implements Named {
    int sides() {
        return 4;
    }

    public String name() {
        return "square";
    }
}

class Circle extends Shape implements Named {
    public String name() {
        return "circle";
    }
}

class Tag implements Named {
    public String name() {
        return "tag";
    }
}

class Many0 extends Shape {}

class Many1 extends Shape {}

class Many2 extends Shape {}

class Many3 extends Shape {}

class Many4 extends Shape {}

class Many5 extends Shape {}

class Many6 extends Shape {}

class Many7 extends Shape {}

class Many8 extends Shape {}

class Many9 extends Shape {}

class Many10 extends Shape {}

class Many11 extends Shape {}

class Many12 extends Shape {}

class Many13 extends Shape {}

class Many14 extends Shape {}

class Many15 extends Shape {}

class Many16 extends Shape {}

class Many17 extends Shape {}

class Tall0 extends Shape implements Named {
    public String name() {
        return "0";
    }
}

class Tall1 extends Shape implements Named {
    public String name() {
        return "1";
    }
}

class Tall2 extends Shape implements Named {
    public String name() {
        return "2";
    }
}

class Tall3 extends Shape implements Named {
    public String name() {
        return "3";
    }
}

class Tall4 extends Shape implements Named {
    public String name() {
        return "4";
    }
}

class Tall5 extends Shape implements Named {
    public String name() {
        return "5";
    }
}

class Tall6 extends Shape implements Named {
    public String name() {
        return "6";
    }
}

class Tall7 extends Shape implements Named {
    public String name() {
        return "7";
    }
}

class Tall8 extends Shape implements Named {
    public String name() {
        return "8";
    }
}

class Tall9 extends Shape implements Named {
    public String name() {
        return "9";
    }
}

class Tall10 extends Shape implements Named {
    public String name() {
        return "10";
    }
}

class Tall11 extends Shape implements Named {
    public String name() {
        return "11";
    }
}

class Tall12 extends Shape implements Named {
    public String name() {
        return "12";
    }
}

class Tall13 extends Shape implements Named {
    public String name() {
        return "13";
    }
}

class Tall14 extends Shape implements Named {
    public String name() {
        return "14";
    }
}

class Tall15 extends Shape implements Named {
    public String name() {
        return "15";
    }
}

class Tall16 extends Shape implements Named {
    public String name() {
        return "16";
    }
}

class Tall17 extends Shape implements Named {
    public String name() {
        return "17";
    }
}

interface Trait0 {}

interface Trait1 {}

interface Trait2 {}

interface Trait3 {}

interface Trait4 {}

interface Trait5 {}

interface Trait6 {}

interface Trait7 {}

interface Trait8 {}

interface Trait9 {}

interface Trait10 {}

interface Trait11 {}

interface Trait12 {}

interface Trait13 {}

interface Trait14 {}

interface Trait15 {}

interface Trait16 {}

class Traits
        implements Trait0, Trait1, Trait2, Trait3, Trait4, Trait5, Trait6, Trait7, Trait8, Trait9, Trait10, Trait11, Trait12, Trait13, Trait14, Trait15 {}

class TraitsA extends Traits implements Trait16 {}

class TraitsB extends Traits implements Trait16 {}

class Joins {
    static int count;

    static void open(int k) throws IOException {
        if (k == 1) throw new FileNotFoundException("1");
        if (k == 2) throw new IOException("2");
        if (k == 3) throw new IllegalStateException("3");
    }

    static void io(IOException e) {}

    static void any(Exception e) {}

    // the superclass is one of the two
    static void subclass(int k) {
        IOException x = null;
        try {
            open(k);
        } catch (FileNotFoundException e) {
            count++;
            x = e;
        } catch (IOException e) {
            count--;
            x = e;
        }
        if (x != null) io(x);
        count += k;
    }

    // the superclass is neither
    static void siblings(int k) {
        Exception x = null;
        try {
            open(k);
        } catch (IllegalStateException e) {
            count++;
            x = e;
        } catch (IOException e) {
            count--;
            x = e;
        }
        if (x != null) any(x);
        count += k;
    }

    // classes of the app
    static int shapes(boolean b) {
        Shape s;
        if (b) {
            s = new Square();
        } else {
            count++;
            s = new Circle();
        }
        return s.sides() + s.hashCode();
    }

    // no common superclass, one interface, taken by a call
    static String named(boolean b) {
        Named n;
        if (b) {
            n = new Square();
        } else {
            count++;
            n = new Tag();
        }
        return n.name() + n.hashCode();
    }

    // interfaces of the platform
    static int collections(boolean b) {
        Collection<String> c;
        if (b) {
            c = new ArrayList<>();
        } else {
            count++;
            c = new HashSet<>();
        }
        c.add("x");
        return c.size();
    }

    // nothing in common: `Object`, and a cast where more is asked
    static int unrelated(boolean b, Object o) {
        Object v;
        if (b) {
            v = o;
        } else {
            count++;
            v = "text";
        }
        if (v instanceof String) return ((String) v).length();
        return v.hashCode();
    }

    // an element is what the array holds
    static int element(boolean b, String[] a, List<String> l) {
        CharSequence s;
        if (b) {
            s = a[0];
        } else {
            count++;
            s = new StringBuilder("y");
        }
        return s.length();
    }

    // one type and null
    static String orNull(boolean b, String[] a) {
        String s = null;
        if (b) s = a[1];
        count++;
        return s;
    }

    // chars that only constants reach
    static void sign(boolean b, StringBuilder out, char[] a) {
        char c = b ? '-' : '+';
        out.append(c);
        a[0] = c;
    }

    // one dimension of two
    static String[][] rows(int n) {
        String[][] r = new String[n][];
        r[0] = new String[2];
        return r;
    }

    private void done() {}

    // nothing reads the result of a call that has none
    static void calls(Joins j) {
        j.done();
    }

    // a copy of a parameter takes the parameter's type
    static Object walk(Shape s, int n) {
        Shape at = s;
        while (n-- > 0) at = new Square();
        return at.sides() > 0 ? at : null;
    }

    static Object some() {
        return 5;
    }

    // the parameter's register takes a value its type does not
    static int reused(String s, boolean b) {
        Object at = s;
        if (b) at = some();
        return at.hashCode();
    }

    // javac refuses `Integer instanceof String`
    static boolean asked(int n) {
        Object v = Integer.valueOf(n);
        count = v.hashCode();
        return v instanceof String;
    }

    // only the length of the array is read
    static int lengths(boolean b) {
        Shape[] a;
        if (b) {
            count++;
            a = new Square[4];
        } else {
            a = new Circle[2];
        }
        return a.length;
    }

    // more classes than a set of them holds
    static int many(int k) {
        Shape s;
        switch (k) {
            case 0: s = new Many0(); break;
            case 1: s = new Many1(); break;
            case 2: s = new Many2(); break;
            case 3: s = new Many3(); break;
            case 4: s = new Many4(); break;
            case 5: s = new Many5(); break;
            case 6: s = new Many6(); break;
            case 7: s = new Many7(); break;
            case 8: s = new Many8(); break;
            case 9: s = new Many9(); break;
            case 10: s = new Many10(); break;
            case 11: s = new Many11(); break;
            case 12: s = new Many12(); break;
            case 13: s = new Many13(); break;
            case 14: s = new Many14(); break;
            case 15: s = new Many15(); break;
            case 16: s = new Many16(); break;
            case 17: s = new Many17(); break;
            default: s = new Square();
        }
        count++;
        return s.sides();
    }

    // an allocation goes into the register of a parameter of another class
    static Object built(String s, int n) {
        Object at = s;
        if (n > 0) at = new StringBuilder(n);
        count++;
        return at;
    }

    static Object grown(String s, int n) {
        Object at = s;
        while (at.hashCode() < n) at = new StringBuilder(n);
        return at;
    }

    static Object swapped(int[] a, int n) {
        Object at = a;
        if (a[n] > 0) at = new String[n];
        count++;
        return at;
    }

    // an array of a subclass fits, and needs no cast to be stored into
    static Object[] stored(Object[] p, int n, Object o) {
        if (n > 0) p = new String[2];
        count++;
        p[0] = o;
        return p;
    }

    static int[] ints() {
        return new int[] {1, 2};
    }

    static Number[] numbers() {
        return new Number[] {1};
    }

    // the array and the tested Object are one register
    static int tested(int n) {
        int[] a = ints();
        Object o = a;
        int r = 0;
        if (o instanceof String) r = 7;
        a[0] = n;
        return r + a[1] + a.length;
    }

    static int texts(String[] a) {
        Object o = a;
        if (o instanceof Integer) return 1;
        return a[0].length() + a.length;
    }

    // this one compiles as it is
    static int comparable() {
        Number[] a = numbers();
        if (a instanceof Comparable[]) return a.length + 100;
        return a.length;
    }

    static int unread(int n) {
        Object o = Integer.valueOf(n);
        boolean b = o instanceof String;
        return o.hashCode();
    }

    static Shape[] manyArrays(Shape[] a, int k) {
        switch (k) {
            case 0: count++; a = new Many0[] {new Many0()}; break;
            case 1: count++; a = new Many1[] {new Many1()}; break;
            case 2: count++; a = new Many2[] {new Many2()}; break;
            case 3: count++; a = new Many3[] {new Many3()}; break;
            case 4: count++; a = new Many4[] {new Many4()}; break;
            case 5: count++; a = new Many5[] {new Many5()}; break;
            case 6: count++; a = new Many6[] {new Many6()}; break;
            case 7: count++; a = new Many7[] {new Many7()}; break;
            case 8: count++; a = new Many8[] {new Many8()}; break;
            case 9: count++; a = new Many9[] {new Many9()}; break;
            case 10: count++; a = new Many10[] {new Many10()}; break;
            case 11: count++; a = new Many11[] {new Many11()}; break;
            case 12: count++; a = new Many12[] {new Many12()}; break;
            case 13: count++; a = new Many13[] {new Many13()}; break;
            case 14: count++; a = new Many14[] {new Many14()}; break;
            case 15: count++; a = new Many15[] {new Many15()}; break;
            case 16: count++; a = new Many16[] {new Many16()}; break;
            case 17: count++; a = new Many17[] {new Many17()}; break;
        }
        count++;
        a[0].sides();
        return a;
    }

    // more classes than a set of them holds, used by an interface of each: the
    // class they share does not have it
    static String manyNamed(int k) {
        Named n = null;
        switch (k) {
            case 0: n = new Tall0(); break;
            case 1: n = new Tall1(); break;
            case 2: n = new Tall2(); break;
            case 3: n = new Tall3(); break;
            case 4: n = new Tall4(); break;
            case 5: n = new Tall5(); break;
            case 6: n = new Tall6(); break;
            case 7: n = new Tall7(); break;
            case 8: n = new Tall8(); break;
            case 9: n = new Tall9(); break;
            case 10: n = new Tall10(); break;
            case 11: n = new Tall11(); break;
            case 12: n = new Tall12(); break;
            case 13: n = new Tall13(); break;
            case 14: n = new Tall14(); break;
            case 15: n = new Tall15(); break;
            case 16: n = new Tall16(); break;
            case 17: n = new Tall17(); break;
        }
        count++;
        return n.name();
    }

    static String manyNamedParam(Named n, int k) {
        switch (k) {
            case 0: count++; n = new Tall0(); break;
            case 1: count++; n = new Tall1(); break;
            case 2: count++; n = new Tall2(); break;
            case 3: count++; n = new Tall3(); break;
            case 4: count++; n = new Tall4(); break;
            case 5: count++; n = new Tall5(); break;
            case 6: count++; n = new Tall6(); break;
            case 7: count++; n = new Tall7(); break;
            case 8: count++; n = new Tall8(); break;
            case 9: count++; n = new Tall9(); break;
            case 10: count++; n = new Tall10(); break;
            case 11: count++; n = new Tall11(); break;
            case 12: count++; n = new Tall12(); break;
            case 13: count++; n = new Tall13(); break;
            case 14: count++; n = new Tall14(); break;
            case 15: count++; n = new Tall15(); break;
            case 16: count++; n = new Tall16(); break;
            case 17: count++; n = new Tall17(); break;
        }
        count++;
        return n.name();
    }

    // the same, written to a parameter
    static String manyIntoParam(Named n, boolean z, int k) {
        Named m = null;
        switch (k) {
            case 0: m = new Tall0(); break;
            case 1: m = new Tall1(); break;
            case 2: m = new Tall2(); break;
            case 3: m = new Tall3(); break;
            case 4: m = new Tall4(); break;
            case 5: m = new Tall5(); break;
            case 6: m = new Tall6(); break;
            case 7: m = new Tall7(); break;
            case 8: m = new Tall8(); break;
            case 9: m = new Tall9(); break;
            case 10: m = new Tall10(); break;
            case 11: m = new Tall11(); break;
            case 12: m = new Tall12(); break;
            case 13: m = new Tall13(); break;
            case 14: m = new Tall14(); break;
            case 15: m = new Tall15(); break;
            case 16: m = new Tall16(); break;
            case 17: m = new Tall17(); break;
        }
        count += m.hashCode();
        if (z) {
            n = m;
        }
        count++;
        return n.name();
    }

    static String manyNamedElement(int k) {
        Named[] a = null;
        switch (k) {
            case 0: a = new Tall0[1]; break;
            case 1: a = new Tall1[1]; break;
            case 2: a = new Tall2[1]; break;
            case 3: a = new Tall3[1]; break;
            case 4: a = new Tall4[1]; break;
            case 5: a = new Tall5[1]; break;
            case 6: a = new Tall6[1]; break;
            case 7: a = new Tall7[1]; break;
            case 8: a = new Tall8[1]; break;
            case 9: a = new Tall9[1]; break;
            case 10: a = new Tall10[1]; break;
            case 11: a = new Tall11[1]; break;
            case 12: a = new Tall12[1]; break;
            case 13: a = new Tall13[1]; break;
            case 14: a = new Tall14[1]; break;
            case 15: a = new Tall15[1]; break;
            case 16: a = new Tall16[1]; break;
            case 17: a = new Tall17[1]; break;
        }
        Named n = a[0];
        count++;
        n.name();
        return n.name();
    }

    // more uses than a set of types holds, the last one not of the class shared
    static <T extends Traits & Trait16> void manyUses(int k) {
        T t;
        if (k > 0) {
            t = (T) new TraitsA();
        } else {
            count++;
            t = (T) new TraitsB();
        }
        take0(t);
        take1(t);
        take2(t);
        take3(t);
        take4(t);
        take5(t);
        take6(t);
        take7(t);
        take8(t);
        take9(t);
        take10(t);
        take11(t);
        take12(t);
        take13(t);
        take14(t);
        take15(t);
        take16(t);
    }

    static void take0(Trait0 t) {}

    static void take1(Trait1 t) {}

    static void take2(Trait2 t) {}

    static void take3(Trait3 t) {}

    static void take4(Trait4 t) {}

    static void take5(Trait5 t) {}

    static void take6(Trait6 t) {}

    static void take7(Trait7 t) {}

    static void take8(Trait8 t) {}

    static void take9(Trait9 t) {}

    static void take10(Trait10 t) {}

    static void take11(Trait11 t) {}

    static void take12(Trait12 t) {}

    static void take13(Trait13 t) {}

    static void take14(Trait14 t) {}

    static void take15(Trait15 t) {}

    static void take16(Trait16 t) {}
}
