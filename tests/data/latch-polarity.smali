# dexllm#140: a do-while's `} while (cond)` must be the condition the bytecode
# LOOPS on. Each latch below leaves the loop on its TRUE branch (the test the
# writer used to print as-is) or, as a control, re-enters on it.

.class public LP;
.super Ljava/lang/Object;

.method public static n()I
    .registers 1
    const/4 v0, 0
    return v0
.end method

.method public static a()V
    .registers 0
    return-void
.end method

# if-eq leaves: loops while n() != p0
.method public static exitOnEq(I)V
    .registers 2
    :loop
    invoke-static {}, LP;->a()V
    invoke-static {}, LP;->n()I
    move-result v0
    if-eq v0, p0, :exit
    goto :loop
    :exit
    return-void
.end method

# control: if-ne re-enters, printed as written
.method public static loopOnNe(I)V
    .registers 2
    :loop
    invoke-static {}, LP;->a()V
    invoke-static {}, LP;->n()I
    move-result v0
    if-ne v0, p0, :loop
    return-void
.end method

# if-eqz leaves (a test against zero): loops while n() != 0
.method public static exitOnZero()V
    .registers 1
    :loop
    invoke-static {}, LP;->a()V
    invoke-static {}, LP;->n()I
    move-result v0
    if-eqz v0, :exit
    goto :loop
    :exit
    return-void
.end method

# the XmlPullParser idiom: leaves on START_TAG (2) or END_DOCUMENT (1), so it
# loops while n() != 2 && n() != 1
.method public static exitOnEither()V
    .registers 2
    :loop
    invoke-static {}, LP;->n()I
    move-result v0
    const/4 v1, 2
    if-eq v0, v1, :exit
    const/4 v1, 1
    if-eq v0, v1, :exit
    goto :loop
    :exit
    return-void
.end method

# a try at the loop header (its branches are remapped to the TryBlock), whose
# latch leaves on true: loops while p0 != 0
.method public static tryHeadExit(I)V
    .registers 3
    :head
    :t1s
    invoke-static {}, LP;->a()V
    :t1e
    .catch Ljava/lang/Exception; {:t1s .. :t1e} :h1
    :c1
    add-int/lit8 p0, p0, -1
    if-eqz p0, :exit
    goto :head
    :exit
    return-void
    :h1
    move-exception v0
    goto :c1
.end method
