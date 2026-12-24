# Two classes that extend one another. A dex may hold them; no class loader will.
# Assemble: smali a -a 26 class-cycle.smali class-cycle-b.smali
.class public LCycleA;
.super LCycleB;

# each turn moves an `LCycleA;` to where an `LCycleB;` was, and back
.method public static swap(I)V
    .registers 4
    sget-object v0, LCycleA;->a:LCycleA;
    sget-object v1, LCycleA;->b:LCycleB;
    :top
    invoke-static {v0, v1, v1}, LCycleA;->use(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V
    move-object v2, v0
    move-object v0, v1
    move-object v1, v2
    add-int/lit8 p0, p0, -1
    if-gtz p0, :top
    return-void
.end method
