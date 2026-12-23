"""Write long-methods.smali: `python long-methods.py > long-methods.smali`.

Nothing in it is nested, so its length must not cost depth. `shared` has one
handler for many ranges, each of a type of its own.
"""

N = 1500
RANGES, CALLS = 600, 400  # of one handler: too much to write once per range

print(".class public LLong;\n.super Ljava/lang/Object;")
print("\n.method public static ifs(I)V\n    .registers 2")
for i in range(N):
    print(f"    if-eqz p0, :l{i}\n    invoke-static {{}}, LR;->a()V\n    :l{i}")
    print("    invoke-static {}, LR;->b()V")
print("    return-void\n.end method")

print("\n.method public static tries()V\n    .registers 2")
for i in range(N):
    print(f"    :s{i}\n    invoke-static {{}}, LR;->a()V\n    :e{i}")
    print(f"    :n{i}\n    invoke-static {{}}, LR;->b()V")
print("    return-void")
for i in range(N):
    print(f"    :h{i}\n    move-exception v0\n    invoke-static {{}}, LR;->c()V")
    print(f"    goto/32 :n{i}\n    .catchall {{:s{i} .. :e{i}}} :h{i}")
print(".end method")

print("\n.method public static shared()V\n    .registers 2")
for i in range(RANGES):
    print(f"    :s{i}\n    invoke-static {{}}, LR;->a()V\n    :e{i}")
    print(f"    .catch LE{i}; {{:s{i} .. :e{i}}} :h")
print("    return-void\n    :h\n    move-exception v0")
print("    invoke-static {}, LR;->c()V\n" * CALLS + "    return-void\n.end method")
