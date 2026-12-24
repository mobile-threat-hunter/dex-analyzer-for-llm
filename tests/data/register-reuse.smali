# Registers one variable of the source shares with another (dexllm#103, dexllm#104).
# Assemble: smali a -a 26 register-reuse.smali
.class public LReuse;
.super Ljava/lang/Object;
.field adapter:Ljava/util/List;

# the flag is never read; its register is reused for an object
.method public reused(Z)I
    .registers 3
    iget-object p1, p0, LReuse;->adapter:Ljava/util/List;
    invoke-interface {p1}, Ljava/util/List;->size()I
    invoke-interface {p1}, Ljava/util/List;->hashCode()I
    move-result p1
    return p1
.end method

.method public one(Z)Ljava/lang/Object;
    .registers 3
    iget-object p1, p0, LReuse;->adapter:Ljava/util/List;
    if-eqz p1, :no
    invoke-interface {p1}, Ljava/util/List;->clear()V
    :no
    return-object p1
.end method

# a genuine merge of the argument and a write
.method public merged(Z)Z
    .registers 3
    if-eqz p1, :out
    iget-object v0, p0, LReuse;->adapter:Ljava/util/List;
    invoke-interface {v0}, Ljava/util/List;->isEmpty()Z
    move-result p1
    :out
    return p1
.end method

# a second `try` starts at the move-result, which splits it from its invoke,
# and the first one's handler is built between the two
.method public static apart(Ljava/lang/String;)I
    .registers 3
    :a
    invoke-virtual {p0}, Ljava/lang/String;->length()I
    :b
    move-result v0
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    :c
    return v0
    :h
    move-exception v1
    invoke-virtual {v1}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;
    const/4 v0, 0
    return v0
    .catch Ljava/lang/IllegalStateException; {:a .. :b} :h
    .catch Ljava/lang/Error; {:b .. :c} :h
.end method

# both defs are constants, the last one written with a const/4
.method public static unsplit(ZI)I
    .registers 4
    const/16 v0, 0xc8
    if-eqz p0, :a
    const/4 v0, 0x1
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    add-int v0, v0, p1
    return v0
.end method

.method public static unsplitLast(Z)V
    .registers 3
    const/16 v0, 0xc8
    if-eqz p0, :a
    const/4 v0, 0x1
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    return-void
.end method

.method public static unsplitSwapped(Z)V
    .registers 3
    const/4 v0, 0x1
    if-eqz p0, :a
    const/16 v0, 0xc8
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    return-void
.end method

.method public static wide(Z)V
    .registers 3
    const v0, 0x12345
    if-eqz p0, :a
    const/16 v0, 0x7f
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    return-void
.end method

# v0 is moved into the flag v1 and into v2, which nothing reads
.method public static deadMove(ZZ)Z
    .registers 7
    const/4 v0, 0x0
    if-eqz p0, :a
    const/4 v0, 0x1
    :a
    move v3, v0
    move v2, v3
    invoke-static {}, LReuse;->flag()Z
    move-result v1
    if-eqz p1, :b
    move v1, v0
    :b
    invoke-static {v1}, LReuse;->use(Z)V
    return v1
.end method

.method public static liveMove(ZZ)Z
    .registers 7
    const/4 v0, 0x0
    if-eqz p0, :a
    const/4 v0, 0x1
    :a
    invoke-static {}, LReuse;->flag()Z
    move-result v1
    if-eqz p1, :b
    move v1, v0
    :b
    invoke-static {v1}, LReuse;->use(Z)V
    return v1
.end method

.method public static flag()Z
    .registers 1
    const/4 v0, 0x1
    return v0
.end method

.method public static use(Z)V
    .registers 1
    return-void
.end method

.method public static deadMoveB(ZZ[B)V
    .registers 8
    const/16 v0, 0x5
    if-eqz p0, :a
    const/16 v0, 0x7f
    :a
    move v3, v0
    move v2, v3
    const/4 v4, 0x0
    aget-byte v1, p2, v4
    if-eqz p1, :b
    move v1, v0
    :b
    invoke-static {v1}, Ljava/lang/Byte;->valueOf(B)Ljava/lang/Byte;
    return-void
.end method

.method public static liveMoveB(ZZ[B)V
    .registers 8
    const/16 v0, 0x5
    if-eqz p0, :a
    const/16 v0, 0x7f
    :a
    const/4 v4, 0x0
    aget-byte v1, p2, v4
    if-eqz p1, :b
    move v1, v0
    :b
    invoke-static {v1}, Ljava/lang/Byte;->valueOf(B)Ljava/lang/Byte;
    return-void
.end method

.method public static unsplitByte(Z)V
    .registers 3
    const/16 v0, 0xc8
    if-eqz p0, :a
    const/4 v0, 0x1
    :a
    int-to-byte v0, v0
    invoke-static {v0}, Ljava/lang/Byte;->valueOf(B)Ljava/lang/Byte;
    return-void
.end method

.method public static loopByte(I)V
    .registers 3
    const/16 v0, 0xc8
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    int-to-byte v0, v0
    if-eqz v0, :a
    return-void
.end method

.method public static deadWrite(ZI)V
    .registers 4
    const/16 v0, 0xc8
    if-eqz p0, :a
    const/16 v0, 0x7f
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    int-to-byte v0, p1
    return-void
.end method

.method public static deadWriteOne(ZI)V
    .registers 4
    const/16 v0, 0xc8
    invoke-static {v0, v0}, Ljava/lang/Math;->max(II)I
    int-to-byte v0, p1
    return-void
.end method

.method public static deadWriteCall(ZI)V
    .registers 4
    invoke-static {p1}, Ljava/lang/Integer;->bitCount(I)I
    move-result v0
    invoke-static {v0, v0}, Ljava/lang/Math;->max(II)I
    int-to-byte v0, p1
    return-void
.end method

.method public static deadWriteRef(ZI)V
    .registers 4
    const/16 v0, 0xc8
    if-eqz p0, :a
    const/16 v0, 0x7f
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    const-string v0, "x"
    return-void
.end method

# an `int` copy and a `long` copy reach one register: no verifier accepts it, and
# the typing of copies must still come to an end
.method public static bothWidths(IJ)I
    .registers 6
    :top
    if-eqz p0, :a
    move v0, p0
    goto :b
    :a
    move-wide v0, p1
    :b
    move v2, v0
    move-wide p1, v0
    add-int/lit8 p0, v2, 0x1
    if-lez p0, :top
    return v0
.end method

# the `long` in v0 is dead when v0 is written again as half of nothing
.method public static staleLong(JI)I
    .registers 6
    move-wide v0, p0
    invoke-static {v0, v1}, Ljava/lang/Long;->toString(J)Ljava/lang/String;
    move v0, p2
    if-eqz p2, :a
    const/4 v0, 0x5
    :a
    invoke-static {v0}, Ljava/lang/Integer;->bitCount(I)I
    return v0
.end method

# the same for a flag
.method public static staleFlag(ZI)I
    .registers 5
    move v0, p0
    invoke-static {v0}, LReuse;->use(Z)V
    move v0, p1
    if-eqz p1, :a
    const/4 v0, 0x1
    :a
    add-int/lit8 v0, v0, 0x3
    return v0
.end method

# a constant that is a `double` on one side and an array element on the other
.method public static constOrElement(Z[D)D
    .registers 6
    const-wide/16 v0, 0x0
    if-eqz p0, :a
    const/4 v2, 0x0
    aget-wide v0, p1, v2
    :a
    return-wide v0
.end method

.method public static unsignedShifts(IJI)J
    .registers 8
    ushr-int v0, p0, p3
    ushr-int/lit8 v0, v0, 0x3
    ushr-int/2addr p0, v0
    invoke-static {p0}, Ljava/lang/Integer;->bitCount(I)I
    ushr-long v0, p1, p3
    ushr-long/2addr v0, p0
    return-wide v0
.end method

# the handler of the division sees it raise, so it stays; its value is of no use
.method public static deadIntoParam(ZII)Z
    .registers 4
    :a
    div-int p0, p1, p2
    :b
    const/4 p0, 0x1
    return p0
    :h
    move-exception p1
    const/4 p0, 0x0
    return p0
    .catch Ljava/lang/ArithmeticException; {:a .. :b} :h
.end method

# javac computes in the register of a `byte` parameter
.method public static unsigned(B)I
    .registers 1
    if-gez p0, :a
    add-int/lit16 p0, p0, 0x100
    :a
    return p0
.end method

.method public static narrowKept(BB)B
    .registers 2
    if-gez p0, :a
    move p0, p1
    :a
    and-int/2addr p0, p1
    return p0
.end method

# the first block is a loop's header, so the copy needs a block of its own
.method public static unsignedLoop(C)I
    .registers 1
    :top
    add-int/lit8 p0, p0, -0x1
    invoke-static {p0}, Ljava/lang/Integer;->bitCount(I)I
    if-gtz p0, :top
    return p0
.end method

# the register also takes an exception nothing reads
.method public static unsignedCaught(S)I
    .registers 1
    :a
    invoke-static {p0}, Ljava/lang/Integer;->bitCount(I)I
    :b
    add-int/lit8 p0, p0, 0x7
    return p0
    :h
    move-exception p0
    const p0, 0x12345
    return p0
    .catch Ljava/lang/IllegalStateException; {:a .. :b} :h
.end method

# an exception nothing reads, on a path that does not write the `int`
.method public static caughtIntoInt(I)I
    .registers 3
    const/16 v0, 0x64
    :a
    invoke-static {p0}, Ljava/lang/Integer;->bitCount(I)I
    :b
    goto :c
    :h
    move-exception v0
    :c
    const/16 v0, 0x7
    if-gtz p0, :d
    move v0, p0
    :d
    return v0
    .catch Ljava/lang/IllegalStateException; {:a .. :b} :h
.end method

.method public static caughtIntoParam(II)I
    .registers 3
    :a
    invoke-static {p0}, Ljava/lang/Integer;->bitCount(I)I
    :b
    goto :c
    :h
    move-exception p1
    :c
    const/4 p1, 0x7
    invoke-static {p1}, Ljava/lang/Integer;->bitCount(I)I
    return p1
    .catch Ljava/lang/IllegalStateException; {:a .. :b} :h
.end method

# the flag is copied into the parameter; its register later holds an object
.method public static flagIntoParam(ZLjava/lang/String;)Z
    .registers 4
    if-nez p0, :b
    invoke-virtual {p1}, Ljava/lang/String;->length()I
    move-result v0
    if-nez v0, :a
    const/4 v0, 0x1
    goto :m
    :a
    const/4 v0, 0x0
    :m
    move p0, v0
    :b
    move-object v0, p1
    invoke-virtual {v0}, Ljava/lang/String;->length()I
    return p0
.end method

# two constants copied into a register whose other value nothing reads
.method public flagsBesideObject(Ljava/lang/String;)V
    .registers 5
    const/4 v0, 0x1
    const/4 v1, 0x0
    if-eqz p1, :a
    move v2, v0
    goto :b
    :a
    move v2, v1
    :b
    invoke-static {v2}, LReuse;->use(Z)V
    iget-object v2, p0, LReuse;->adapter:Ljava/util/List;
    iget-object v0, p0, LReuse;->adapter:Ljava/util/List;
    invoke-interface {v0}, Ljava/util/List;->clear()V
    iget-object v1, p0, LReuse;->adapter:Ljava/util/List;
    invoke-interface {v1}, Ljava/util/List;->clear()V
    return-void
.end method

.method public static takeList(Ljava/util/List;)V
    .registers 1
    return-void
.end method

.method public static takeText(Ljava/lang/String;)V
    .registers 1
    return-void
.end method

# one null, copied to where a list and a string are wanted
.method public static nulls(Z)V
    .registers 4
    const/4 v0, 0x0
    move-object v1, v0
    move-object v2, v0
    if-eqz p0, :a
    invoke-static {v1}, LReuse;->takeList(Ljava/util/List;)V
    :a
    invoke-static {v2}, LReuse;->takeText(Ljava/lang/String;)V
    return-void
.end method

.method public static nullLoop(Z)V
    .registers 4
    const/4 v0, 0x0
    move-object v1, v0
    :top
    invoke-static {v1}, LReuse;->takeList(Ljava/util/List;)V
    move-object v1, v0
    if-nez p0, :top
    invoke-static {v0}, LReuse;->takeText(Ljava/lang/String;)V
    return-void
.end method

# v0 has one value anyone reads, a `long`; its last write is an object
.method public static oneLong(J)J
    .registers 6
    add-long v0, p0, p0
    invoke-static {v0, v1}, Ljava/lang/Long;->toString(J)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v2}, Ljava/lang/String;->length()I
    move-wide p0, v0
    const-string v0, "x"
    return-wide p0
.end method
