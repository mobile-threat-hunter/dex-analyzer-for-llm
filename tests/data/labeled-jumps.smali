# dexllm#139 / dexllm#141 fixture: loop jumps inside a packed-switch, which
# d8 does not produce from a small Java switch. Assemble with
#   java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main \
#        a --api 26 -o labeled-jumps.dex labeled-jumps.smali
.class public LT;
.super Ljava/lang/Object;

.method static n()I
    .registers 1
    const/4 v0, 0x0
    return v0
.end method

.method static c()Z
    .registers 1
    const/4 v0, 0x0
    return v0
.end method

.method static t(I)Z
    .registers 2
    const/4 v0, 0x0
    return v0
.end method

.method static a()V
    .registers 0
    return-void
.end method

.method static b()V
    .registers 0
    return-void
.end method

.method static add(I)V
    .registers 1
    return-void
.end method

# The dexllm#139 issue body, verbatim: case 2 leaves the loop.
.method static issue()V
    .registers 2
    :head
    invoke-static {}, LT;->n()I
    move-result v0
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    return-void
    :k1
    invoke-static {}, LT;->a()V
    goto :head
    :k2
    invoke-static {v0}, LT;->t(I)Z
    move-result v1
    if-nez v1, :out
    goto :head
    :out
    invoke-static {v0}, LT;->add(I)V
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method

# A case whose only statement leaves the loop (EmitStatement's break).
.method static caseExits()V
    .registers 2
    :head
    invoke-static {}, LT;->n()I
    move-result v0
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    goto :head
    :k1
    invoke-static {}, LT;->a()V
    goto :head
    :k2
    invoke-static {v0}, LT;->add(I)V
    goto :out
    :out
    invoke-static {}, LT;->a()V
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method

# A pretest loop with a switch that leaves it from one case.
.method static pretest()V
    .registers 2
    :head
    invoke-static {}, LT;->c()Z
    move-result v0
    if-eqz v0, :out
    invoke-static {}, LT;->n()I
    move-result v0
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    goto :head
    :k1
    invoke-static {}, LT;->a()V
    goto :head
    :k2
    invoke-static {v0}, LT;->t(I)Z
    move-result v1
    if-nez v1, :out
    invoke-static {}, LT;->b()V
    goto :head
    :out
    invoke-static {}, LT;->a()V
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method

# An outer loop's header reached from a switch inside an inner loop.
.method static switchOuterContinue()V
    .registers 2
    :outer
    invoke-static {}, LT;->c()Z
    move-result v0
    if-eqz v0, :done
    :inner
    invoke-static {}, LT;->n()I
    move-result v0
    if-eqz v0, :innerout
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    goto :inner
    :k1
    invoke-static {}, LT;->a()V
    goto :inner
    :k2
    invoke-static {v0}, LT;->add(I)V
    goto :outer
    :innerout
    invoke-static {}, LT;->b()V
    goto :outer
    :done
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method

# A case ending in a plain goto to the loop exit (the statement path).
.method static pretestGoto()V
    .registers 2
    :head
    invoke-static {}, LT;->c()Z
    move-result v0
    if-eqz v0, :out
    invoke-static {}, LT;->n()I
    move-result v0
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    goto :head
    :k1
    invoke-static {}, LT;->a()V
    goto :head
    :k2
    invoke-static {v0}, LT;->add(I)V
    goto :out
    :out
    invoke-static {}, LT;->a()V
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method

# A do-while whose switch leaves it from one case (from the correctness review).
.method static doSwitch()V
    .registers 2
    :head
    invoke-static {}, LT;->n()I
    move-result v0
    packed-switch v0, :sw
    invoke-static {}, LT;->b()V
    goto :latch
    :k1
    invoke-static {}, LT;->a()V
    goto :latch
    :k2
    invoke-static {v0}, LT;->t(I)Z
    move-result v1
    if-nez v1, :out
    invoke-static {}, LT;->b()V
    :latch
    invoke-static {}, LT;->c()Z
    move-result v1
    if-nez v1, :head
    :out
    invoke-static {v0}, LT;->add(I)V
    return-void
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method


# Control: a switch with no loop keeps its bare case breaks.
.method static noLoop(I)V
    .registers 1
    packed-switch p0, :sw
    invoke-static {}, LT;->b()V
    :end
    return-void
    :k1
    invoke-static {}, LT;->a()V
    goto :end
    :k2
    invoke-static {p0}, LT;->add(I)V
    goto :end
    :sw
    .packed-switch 0x1
        :k1
        :k2
    .end packed-switch
.end method
