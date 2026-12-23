# A copy of a parameter that is written again before the copy is read. Each
# method swaps, or keeps the first value of, its parameters.
.class public LCopies;
.super Ljava/lang/Object;

.method public static native f()V
.end method

.method public static native use(II)I
.end method

.method public static native put(Ljava/lang/String;Ljava/lang/Object;)V
.end method

.method public static native two(Ljava/lang/String;Ljava/lang/String;)V
.end method

.method public static branch(III)I
    .registers 5
    if-eqz p2, :join
    move v1, p1
    move p1, p0
    move p0, v1
    :join
    invoke-static {p0, p1}, LCopies;->use(II)I
    move-result v0
    return v0
.end method

.method public static loop(III)I
    .registers 5
    :head
    if-eqz p2, :out
    move v1, p1
    move p1, p0
    move p0, v1
    add-int/lit8 p2, p2, -0x1
    goto :head
    :out
    invoke-static {p0, p1}, LCopies;->use(II)I
    move-result v0
    return v0
.end method

.method public static handler(II)I
    .registers 5
    :s
    invoke-static {}, LCopies;->f()V
    :e
    .catch Ljava/lang/NullPointerException; {:s .. :e} :h
    invoke-static {}, LCopies;->f()V
    goto :join
    :h
    move-exception v0
    move v1, p1
    move p1, p0
    move p0, v1
    :join
    invoke-static {p0, p1}, LCopies;->use(II)I
    move-result v0
    return v0
.end method

# written on one way only
.method public static first(II)I
    .registers 5
    move v1, p0
    if-eqz p1, :join
    add-int/lit8 p0, p0, 0x7
    :join
    sub-int v0, p0, v1
    return v0
.end method

# a cast of the parameter, not a plain copy of it
.method public static cast(Ljava/lang/Object;Ljava/lang/Object;I)V
    .registers 5
    move-object v0, p0
    check-cast v0, Ljava/lang/String;
    if-eqz p2, :join
    move-object p0, p1
    :join
    invoke-static {v0, p0}, LCopies;->put(Ljava/lang/String;Ljava/lang/Object;)V
    return-void
.end method

# never written again: no copy is needed
.method public static unwritten(II)I
    .registers 4
    move v0, p0
    invoke-static {}, LCopies;->f()V
    invoke-static {v0, p1}, LCopies;->use(II)I
    move-result v0
    return v0
.end method

# loaded in the try and used in it and after it: the load stays where its
# clause sees it fail
.method public static stringTwice()V
    .registers 2
    :s
    const-string v0, "x"
    invoke-static {v0, v0}, LCopies;->two(Ljava/lang/String;Ljava/lang/String;)V
    :e
    .catch Ljava/lang/OutOfMemoryError; {:s .. :e} :h
    invoke-static {v0, v0}, LCopies;->two(Ljava/lang/String;Ljava/lang/String;)V
    :h
    return-void
.end method

# the handler keeps its exception in the parameter's register
.method public static caughtInAParameter(Ljava/lang/Object;)V
    .registers 2
    :s
    invoke-static {}, LCopies;->f()V
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    :j
    invoke-static {p0, p0}, LCopies;->same(Ljava/lang/Object;Ljava/lang/Object;)V
    return-void
    :h
    move-exception p0
    goto :j
.end method
