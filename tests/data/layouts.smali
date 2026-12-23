# Bodies DAD's own layout fits: they keep it.
.class public LLayouts;
.super Ljava/lang/Object;

.field size:I

# two tests folded into one, the first of which writes the second's operand
.method static folded(I)I
    .registers 2
    if-eqz p0, :one
    const/4 v0, 0x3
    if-ne p0, v0, :two
    :one
    const/4 v0, 0x1
    :join
    return v0
    :two
    const/4 v0, 0x2
    goto :join
.end method

# clauses in the order of the try table
.method static closeQuietly(Ljava/io/Closeable;)V
    .registers 3
    if-eqz p0, :end
    :s
    invoke-interface {p0}, Ljava/io/Closeable;->close()V
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :rethrow
    .catch Ljava/lang/Exception; {:s .. :e} :drop
    :end
    return-void
    :rethrow
    move-exception v0
    throw v0
    :drop
    move-exception v1
    goto :end
.end method

# what dx writes for a synchronized getter: the range ends at the monitor-exit
.method public final size()I
    .registers 2
    monitor-enter p0
    :s
    iget v0, p0, LLayouts;->size:I
    :e
    .catchall {:s .. :e} :h
    monitor-exit p0
    return v0
    :h
    move-exception v0
    monitor-exit p0
    throw v0
.end method

# neither value throws: each goes into the try that uses it
.method static intoTry(Ljava/util/Map;)I
    .registers 4
    const-string v0, "7"
    const/4 v1, 0x0
    check-cast v1, Ljava/util/List;
    :s
    invoke-interface {p0, v0, v1}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    const/4 v0, 0x1
    return v0
    :h
    const/4 v0, 0x2
    return v0
.end method

# loading a string can throw an Error, but there is none to catch in practice
.method static stringIntoTry(Ljava/lang/StringBuilder;)V
    .registers 3
    const-string v0, "7"
    :s
    invoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    :e
    .catchall {:s .. :e} :h
    :h
    return-void
.end method

# nothing reads the quotient, and the handler reuses its register
.method static quotientUnread(II)I
    .registers 4
    :s
    div-int v0, p0, p1
    :e
    .catch Ljava/lang/ArithmeticException; {:s .. :e} :h
    mul-int/lit8 v1, v0, 0x2
    const/4 v0, 0x1
    return v0
    :h
    move-exception v0
    const/4 v0, 0x0
    return v0
.end method

# the throw is inside the range of its own handler: it never gets out
.method static throwsToItself()V
    .registers 1
    :s
    invoke-static {}, LR;->a()V
    :e
    return-void
    :h
    move-exception v0
    throw v0
    :end
    .catchall {:s .. :e} :h
    .catchall {:h .. :end} :h
.end method

# the way back is from a handler nothing reaches: no code comes to the test
.method static neverAgain()V
    .registers 4
    const/4 v2, 0x0
    const/4 v1, 0x7
    sput v1, LR;->f:I
    goto :top
    :h
    move-exception v3
    sput v1, LR;->f:I
    if-nez v2, :test
    :top
    invoke-static {}, LR;->n()I
    move-result v1
    const/4 v2, 0x1
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :test
    goto :last
    :test
    if-eqz v2, :last
    const/4 v2, 0x3
    :last
    sput v1, LR;->f:I
    return-void
    :end
    .catch Ljava/io/IOException; {:test .. :end} :h
.end method

# the inner clause goes on in the outer one, to code that raises nothing
.method static clauseGoesOn(I)V
    .registers 3
    :a
    invoke-static {}, LLayouts;->use()V
    :b
    goto :j
    :g
    move-exception v0
    :c
    invoke-static {}, LLayouts;->use()V
    :d
    goto :i
    :h
    move-exception v0
    const/4 p0, 0x5
    :i
    if-eqz p0, :j
    const/4 p0, 0x1
    :j
    invoke-static {p0}, LLayouts;->use(I)V
    return-void
    .catch Ljava/lang/RuntimeException; {:a .. :b} :g
    .catch Ljava/lang/RuntimeException; {:c .. :d} :h
.end method

# nothing comes to the handler
.method static loopRaisesNothing()V
    .registers 1
    :a
    goto :a
    :h
    move-exception v0
    goto :a
    :z
    .catch Ljava/lang/Throwable; {:a .. :z} :h
.end method

# test_regions.py moves the handler's address one unit back, into the tail of the
# const/high16: two types reach it, so its block is written twice
.method static handlerInATail()V
    .registers 2
    :s
    invoke-static {}, LLayouts;->use()V
    :e
    invoke-static {}, LLayouts;->use()V
    :f
    .catch Ljava/io/IOException; {:s .. :e} :h
    .catch Ljava/lang/RuntimeException; {:e .. :f} :h
    return-void
    const/high16 v0, 0x7f110000
    :h
    move-exception v1
    const/4 v0, 0x2
    new-array v0, v0, [I
    fill-array-data v0, :arr
    array-length v0, v0
    invoke-static {v0}, LLayouts;->pick(I)I
    move-result v0
    packed-switch v0, :sw
    return-void
    :one
    const/4 v0, 0x3
    invoke-static {v0}, LLayouts;->use(I)V
    return-void
    nop
    :arr
    .array-data 4
        0x11
        0x22
    .end array-data
    :sw
    .packed-switch 0x0
        :one
    .end packed-switch
.end method
