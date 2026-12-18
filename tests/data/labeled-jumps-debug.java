// dexllm#139 / dexllm#141 fixture: built with `d8 --debug` (see README).
// swapOuterHead() was reduced from an adversarial fuzz case. Under --debug,
// a backward true branch to an OUTER loop's header sits beside a false-branch
// follow there, and the EmitIf swap must be suppressed for it to stay
// `continue loop0;`. Under --release, d8 lays the method out differently
// and the shape is gone, so this is a separate dex.
class LabeledJumpsDebug {
  static boolean c() { return false; }
  static int n() { return 0; }
  static void h(int x) {}

  static void swapOuterHead() { switch (n()) { case 1: while (true) { while (c()) { for (int i3=0; i3<n(); i3++) { h(3);  if (c()) return; } if (c()) break;  } if (c()) break; } switch (n()) { case 4:  switch (n()) { case 1:  switch (n()) { case 4: h(39); h(17);   h(99);  }   switch (n()) { case 1:  h(38);   h(8);     }    switch (n()) { case 5: h(21);      }      }     }  case 2: while (c()) { h(8); } switch (n()) { case 1: do { while (true) { h(18);  h(45); if (c()) break; }  } while (c()); if (c()) { h(17);  }    for (int i10=0; i10<n(); i10++) { h(10);  h(42); do { h(41);   } while (c()); }     }   for (int i13=0; i13<n(); i13++) {  h(47); }   case 4: switch (n()) { case 2: h(38); h(21);   for (int i18=0; i18<n(); i18++) { h(18);    } h(45);   if (c()) {  while (true) {  h(3);   } } else {  h(32); } h(41);   h(99);  }  case 5: h(42); while (c()) { h(32); h(10); h(47); }     }  h(39);   }
}
