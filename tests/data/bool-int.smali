# Typing of booleans the bytecode computes with as numbers, and back
# (dexllm#100, dexllm#101, dexllm#110). Assemble: smali a -a 26 bool-int.smali
.class public LBoolInt;
.super Ljava/lang/Object;

.field public static num:I

.method public static z()Z
    .registers 1
    sget v0, LBoolInt;->num:I
    if-eqz v0, :f
    const/4 v0, 1
    return v0
    :f
    const/4 v0, 0
    return v0
.end method

.method public static takeI(I)I
    .registers 1
    return p0
.end method

.method public static takeZ(Z)I
    .registers 1
    return p0
.end method

# dexllm#100 (1): v2 is only ever 0/1 and flows into a flag, but it is ANDed
# with an int parameter.
.method public static constLike(ZI)I
    .registers 6
    const/4 v2, 0
    if-eqz p0, :a
    const/4 v2, 1
    :a
    invoke-static {}, LBoolInt;->z()Z
    move-result v3
    if-eqz p1, :b
    move v3, v2
    :b
    if-eqz v3, :c
    and-int v4, v2, p1
    return v4
    :c
    const/4 v0, 0
    return v0
.end method

# dexllm#100 (2): the same source compared with a non-constant int.
.method public static constLikeEq(ZI)I
    .registers 6
    const/4 v2, 0
    if-eqz p0, :a
    const/4 v2, 1
    :a
    invoke-static {}, LBoolInt;->z()Z
    move-result v3
    if-eqz p1, :b
    move v3, v2
    :b
    if-eqz v3, :c
    if-eq v2, p1, :c
    const/4 v0, 7
    return v0
    :c
    const/4 v0, 0
    return v0
.end method

# dexllm#100 (3): ... and with a constant that is neither 0 nor 1.
.method public static constLikeTwo(ZI)I
    .registers 6
    const/4 v2, 0
    if-eqz p0, :a
    const/4 v2, 1
    :a
    invoke-static {}, LBoolInt;->z()Z
    move-result v3
    if-eqz p1, :b
    move v3, v2
    :b
    if-eqz v3, :c
    const/4 v1, 2
    if-eq v2, v1, :c
    const/4 v0, 7
    return v0
    :c
    const/4 v0, 0
    return v0
.end method

# dexllm#101: a boolean call inlined into an int bitwise.
.method public static orTwo(Ljava/lang/String;)I
    .registers 2
    invoke-virtual {p0}, Ljava/lang/String;->isEmpty()Z
    move-result v0
    or-int/lit8 v0, v0, 0x2
    return v0
.end method

# dexllm#101: a boolean xor flowing into an int merge.
.method public static xorMerge(I)I
    .registers 3
    if-eqz p0, :a
    invoke-static {}, LBoolInt;->z()Z
    move-result v1
    xor-int/lit8 v0, v1, 0x1
    goto :b
    :a
    const/4 v0, 5
    :b
    add-int/lit8 v0, v0, 0x3
    return v0
.end method

# a boolean returned from an int method, through a bitwise of two booleans
.method public static andReturn(ZZ)I
    .registers 3
    and-int v0, p0, p1
    return v0
.end method

# a boolean at an int argument, an int field, an int array element, an index,
# a size, a switch, a shift count
.method public static positions(Z[I)I
    .registers 5
    invoke-static {p0}, LBoolInt;->takeI(I)I
    move-result v0
    sput p0, LBoolInt;->num:I
    aput v0, p1, p0
    aput p0, p1, v0
    new-array v1, p0, [I
    array-length v1, v1
    add-int/2addr v0, v1
    packed-switch p0, :sw
    return v0
    :c1
    neg-int v0, p0
    return v0
    :sw
    .packed-switch 0x1
        :c1
    .end packed-switch
.end method

.method public static shift(ZJ)J
    .registers 5
    shl-long v0, p1, p0
    return-wide v0
.end method

# an ordered zero test of a boolean asks about the number
.method public static lez(Z)I
    .registers 2
    if-lez p0, :a
    const/4 v0, 3
    return v0
    :a
    const/4 v0, 4
    return v0
.end method

# boolean == 1, boolean != boolean, boolean == int
.method public static eqs(ZZI)I
    .registers 5
    const/4 v0, 1
    if-ne p0, v0, :a
    const/4 v1, 3
    return v1
    :a
    if-ne p0, p1, :b
    const/4 v1, 4
    return v1
    :b
    if-ne p1, p2, :c
    const/4 v1, 5
    return v1
    :c
    const/4 v1, 6
    return v1
.end method

# dexllm#110: one register holds 1 then 2, and is passed at a boolean parameter.
.method public static intAtBool(I)I
    .registers 4
    const/4 v0, 0
    if-eqz p0, :a
    const/4 v0, 1
    if-lez p0, :a
    const/4 v0, 2
    :a
    invoke-static {v0}, LBoolInt;->takeZ(Z)I
    move-result v1
    add-int/2addr v1, v0
    return v1
.end method

.method public static intParamAtBool(I)Z
    .registers 2
    invoke-static {p0}, LBoolInt;->takeZ(Z)I
    return p0
.end method

# stays boolean: no conversion anywhere
.method public static flags(Ljava/lang/String;Z)Z
    .registers 4
    const/4 v0, 0
    invoke-virtual {p0}, Ljava/lang/String;->isEmpty()Z
    move-result v1
    or-int/2addr v0, v1
    or-int/2addr v0, p1
    xor-int/lit8 v0, v0, 0x1
    return v0
.end method

# `flag |= mask`: the result goes back into a boolean
.method public static compound(ZI)Z
    .registers 3
    and-int/2addr p0, p1
    if-nez p0, :a
    const/4 p0, 0
    :a
    return p0
.end method

# a byte copied into a register a boolean is written to later keeps its value
.method public static byteOrFlag(ZB)I
    .registers 3
    move v0, p1
    if-eqz p0, :a
    const/4 p1, 5
    invoke-static {p1}, LBoolInt;->takeI(I)I
    move-result p1
    if-eqz v0, :a
    invoke-static {}, LBoolInt;->z()Z
    move-result v0
    :a
    invoke-static {p1}, LBoolInt;->takeI(I)I
    return v0
.end method
