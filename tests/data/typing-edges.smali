# Types where the bytecode says little (dexllm#101, dexllm#110, dexllm#135).
# Assemble: smali a -a 26 typing-edges.smali
# The helpers it calls on LEdges; are not declared.
.class public LEdges;
.super Ljava/lang/Object;
.field public static num:I
.field public inst:I

# a boolean and a number in one position
.method public static orderedBools(ZZ)I
    .registers 3
    if-lt p0, p1, :a
    const/4 v0, 1
    return v0
    :a
    const/4 v0, 2
    return v0
.end method

.method public static boolIsFive(Z)I
    .registers 3
    const/4 v0, 5
    if-ne p0, v0, :a
    const/4 v0, 1
    return v0
    :a
    const/4 v0, 2
    return v0
.end method

.method public static indexBool([IZ)I
    .registers 3
    aget v0, p0, p1
    return v0
.end method

.method public static indexBoolPut([IZ)V
    .registers 3
    aput p1, p0, p1
    return-void
.end method

.method public static otherSideEq(II)I
    .registers 6
    const/4 v0, 0
    if-eqz p0, :a
    const/4 v0, 1
    :a
    invoke-static {}, LEdges;->z()Z
    move-result v2
    if-eqz p1, :b
    move v2, v0
    :b
    if-eq p1, v0, :c
    if-eqz v2, :c
    const/4 v1, 1
    return v1
    :c
    const/4 v1, 2
    return v1
.end method


# a parameter given a value its type cannot hold
.method public static byteGetsBig(BI)B
    .registers 3
    if-eqz p1, :a
    const/16 p0, 300
    :a
    invoke-static {p0}, LEdges;->takeI(I)V
    int-to-byte v0, p0
    return v0
.end method

.method public static boolGetsTwo(ZI)I
    .registers 3
    if-eqz p1, :a
    const/4 p0, 2
    :a
    return p0
.end method

.method public static byteOr(BBI)I
    .registers 4
    if-eqz p2, :a
    or-int/2addr p0, p1
    :a
    return p0
.end method

.method public static byteOrB(BBI)B
    .registers 4
    if-eqz p2, :a
    or-int/2addr p0, p1
    :a
    return p0
.end method

.method public static boolXor(ZZI)Z
    .registers 4
    if-eqz p2, :a
    xor-int/2addr p0, p1
    :a
    return p0
.end method


# a register that held another type before or after
.method public static noGroundWide(I)J
    .registers 5
    :top
    move-wide v0, v2
    move-wide v2, v0
    if-lez p0, :top
    return-wide v0
.end method

.method public static ownType3(II)J
    .registers 8
    invoke-static {}, LEdges;->j()J
    move-result-wide v2
    if-eqz p0, :c
    invoke-static {}, LEdges;->j()J
    move-result-wide v0
    if-eqz p1, :j
    goto :m
    :c
    invoke-static {}, LEdges;->d()D
    move-result-wide v0
    invoke-static {v0, v1}, LEdges;->takeD(D)V
    goto :j
    :m
    move-wide v2, v0
    :j
    return-wide v2
.end method

.method public static nestedInts2([[[[II)Z
    .registers 10
    aget-object v5, p0, p1
    invoke-static {v5}, LEdges;->takeO(Ljava/lang/Object;)V
    aget-object v3, v5, p1
    invoke-static {v3}, LEdges;->takeO(Ljava/lang/Object;)V
    aget-object v2, v3, p1
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    aget v1, v2, p1
    new-array v5, p1, [[[F
    invoke-static {v5}, LEdges;->takeO(Ljava/lang/Object;)V
    new-array v3, p1, [[F
    invoke-static {v3}, LEdges;->takeO(Ljava/lang/Object;)V
    new-array v2, p1, [F
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    if-eqz v1, :z
    const/4 v0, 1
    return v0
    :z
    const/4 v0, 0
    invoke-static {}, LEdges;->f()F
    move-result v1
    invoke-static {v1}, LEdges;->takeF(F)V
    return v0
.end method


# nothing but null, read as an object
.method public static nullField(I)I
    .registers 8
    const/4 v0, 0
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    :a
    iget v1, v0, LEdges;->inst:I
    return v1
.end method

.method public static nullIntoTyped(IILjava/lang/String;)Ljava/lang/String;
    .registers 8
    const/4 v0, 0
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    :a
    invoke-static {p2}, LEdges;->s(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    if-eqz p1, :b
    move-object v1, v0
    :b
    invoke-virtual {v1}, Ljava/lang/Object;->hashCode()I
    invoke-virtual {v0}, Ljava/lang/Object;->hashCode()I
    return-object v1
.end method

.method public static nullIntoTypedB(IILjava/lang/String;)I
    .registers 8
    const/4 v0, 0
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    :a
    invoke-static {p2}, LEdges;->s(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    if-eqz p1, :b
    move-object v1, v0
    :b
    invoke-virtual {v0}, Ljava/lang/Object;->hashCode()I
    move-result v3
    invoke-virtual {v1}, Ljava/lang/Object;->hashCode()I
    move-result v2
    add-int/2addr v2, v3
    return v2
.end method

.method public static nullThrown(II)I
    .registers 8
    if-eqz p1, :z
    const/4 v0, 0
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    :a
    throw v0
    :z
    invoke-static {}, LEdges;->i()I
    move-result v0
    add-int/2addr v0, p1
    return v0
.end method


# arrays with only an interface, or only a length, in common
.method public static cloneable(I)Ljava/lang/Cloneable;
    .registers 4
    const/4 v1, 3
    if-eqz p0, :a
    new-array v0, v1, [I
    goto :b
    :a
    new-array v0, v1, [Ljava/lang/String;
    :b
    invoke-static {}, LEdges;->i()I
    return-object v0
.end method

.method public static cloneableParam(Ljava/lang/Cloneable;I)Ljava/lang/Cloneable;
    .registers 4
    const/4 v0, 3
    if-eqz p1, :a
    new-array p0, v0, [Ljava/lang/String;
    :a
    invoke-static {}, LEdges;->i()I
    return-object p0
.end method

.method public static arraysLen(I)I
    .registers 4
    const/4 v1, 3
    if-eqz p0, :a
    new-array v0, v1, [[I
    goto :b
    :a
    new-array v0, v1, [[Ljava/lang/String;
    :b
    array-length v1, v0
    return v1
.end method


# classes nobody declares: LUnk1; LUnk2; LUnkEx;
.method public static unknownJoin(I)V
    .registers 4
    if-eqz p0, :a
    invoke-static {}, LUnk1;->get()LUnk1;
    move-result-object v0
    goto :b
    :a
    invoke-static {}, LUnk2;->get()LUnk2;
    move-result-object v0
    :b
    invoke-static {v0}, LUnk2;->take(LUnk2;)V
    invoke-static {v0}, LUnk2;->take(LUnk2;)V
    return-void
.end method

.method public static unknownParam(LUnk2;I)V
    .registers 4
    if-eqz p1, :a
    invoke-static {}, LUnk1;->get()LUnk1;
    move-result-object p0
    :a
    invoke-static {p0}, LUnk2;->take(LUnk2;)V
    invoke-static {p0}, LUnk2;->take(LUnk2;)V
    return-void
.end method

.method public static caughtUnknown(I)V
    .registers 4
    :s1
    invoke-static {}, LEdges;->i()I
    move-result v1
    if-nez v1, :x
    new-instance v0, Ljava/lang/IllegalStateException;
    invoke-direct {v0}, Ljava/lang/IllegalStateException;-><init>()V
    :e1
    .catch LUnkEx; {:s1 .. :e1} :h
    goto :j
    :h
    move-exception v0
    :j
    invoke-static {v0}, LEdges;->takeT(Ljava/lang/Throwable;)V
    throw v0
    :x
    return-void
.end method

.method public static joinedField(ILEdges;Ljava/lang/String;)I
    .registers 8
    if-eqz p0, :a
    invoke-static {}, LUnk1;->get()LUnk1;
    move-result-object v0
    goto :b
    :a
    invoke-static {}, LUnk2;->get()LUnk2;
    move-result-object v0
    :b
    iget v1, v0, LUnk2;->inst:I
    return v1
.end method

.method public static joinedThrow(I)I
    .registers 8
    if-eqz p0, :a
    invoke-static {}, LUnk1;->get()LUnk1;
    move-result-object v0
    goto :b
    :a
    invoke-static {}, LUnk2;->get()LUnk2;
    move-result-object v0
    :b
    throw v0
.end method

# `flag &= mask` has no compound spelling when the mask is a number
.method public static compound(ZZ)Z
    .registers 4
    if-nez p1, :no
    if-eq p1, p0, :same
    const/4 v0, 0
    goto :and
    :same
    const/4 v0, 1
    :and
    and-int/2addr p0, v0
    invoke-static {}, LEdges;->z()Z
    :no
    return p0
.end method

# the parameter's register is read and written as an array, then holds an object
.method public static arrayThenObject([II)Ljava/lang/Object;
    .registers 5
    array-length v0, p0
    aget v1, p0, p1
    add-int/2addr v0, v1
    aput v0, p0, p1
    if-eqz v0, :a
    invoke-static {}, LEdges;->o()Ljava/lang/Object;
    move-result-object p0
    :a
    return-object p0
.end method

# a constant, a narrow number and a copy of either written to one register
.method public static flagThenByte([BI)B
    .registers 5
    const/4 v1, 1
    const/4 v2, 0
    if-nez p1, :a
    move v0, v1
    goto :b
    :a
    move v0, v2
    :b
    if-eqz v0, :c
    invoke-static {v0}, LEdges;->takeI(I)V
    :c
    aget-byte v0, p0, v2
    return v0
.end method

.method public static copiedFlagA(I)Z
    .registers 4
    const/4 v0, 0
    const/4 v1, 1
    if-eqz p0, :a
    move v2, v0
    goto :b
    :a
    move v2, v1
    :b
    invoke-static {v2}, LEdges;->takeI(I)V
    invoke-static {}, LEdges;->z()Z
    move-result v2
    return v2
.end method

.method public static copiedFlagB(I)Z
    .registers 4
    const/4 v0, 0
    const/4 v1, 1
    if-eqz p0, :a
    move v2, v0
    goto :b
    :a
    move v2, v1
    :b
    xor-int/lit8 v0, v2, 1
    if-eqz v0, :c
    invoke-static {v2}, LEdges;->takeZ(Z)V
    :c
    invoke-static {}, LEdges;->z()Z
    move-result v2
    return v2
.end method

.method public static copiedTwo(Z)Z
    .registers 4
    const/4 v0, 2
    const/4 v1, 0
    if-eqz p0, :a
    move v2, v0
    goto :j
    :a
    move v2, v1
    :j
    if-eqz v2, :c
    invoke-static {v0}, LEdges;->takeI(I)V
    invoke-static {}, LEdges;->flag()Z
    move-result v1
    :c
    return v1
.end method

.method public static copiedNumber(I)V
    .registers 4
    const/4 v0, 0
    const/4 v1, 4
    invoke-static {}, LEdges;->z()Z
    move-result v2
    if-eqz v2, :a
    move v2, v0
    goto :b
    :a
    move v2, v1
    :b
    invoke-static {v2}, LEdges;->takeI(I)V
    invoke-static {}, LEdges;->z()Z
    move-result v2
    if-eqz v2, :c
    invoke-static {v1}, LEdges;->takeI(I)V
    :c
    return-void
.end method

# an array read out of a register that later holds another
.method public static byteThenLong(I)J
    .registers 5
    sget-object v1, LEdges;->bytes:[B
    aget-byte v0, v1, p0
    and-int/lit16 v1, v0, 192
    if-nez v1, :a
    const-wide/16 v1, 0
    return-wide v1
    :a
    int-to-long v1, v0
    const-wide/16 v3, 3
    and-long/2addr v1, v3
    return-wide v1
.end method

.method public static intThenFloats([IZ)I
    .registers 5
    const/4 v0, 1
    aget v0, p0, v0
    if-eqz p1, :a
    invoke-static {}, LEdges;->floats()[F
    move-result-object p0
    :a
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    invoke-static {v0}, Ljava/lang/String;->valueOf(I)Ljava/lang/String;
    return v0
.end method

.method public static intOfFloats(Z)V
    .registers 5
    invoke-static {}, LEdges;->ints()[I
    move-result-object v1
    const/4 v0, 1
    aget v0, v1, v0
    if-eqz p0, :a
    invoke-static {}, LEdges;->floats()[F
    move-result-object v1
    :a
    div-int/lit8 v2, v0, 2
    invoke-static {v1}, LEdges;->takeO(Ljava/lang/Object;)V
    invoke-static {v2}, LEdges;->takeI(I)V
    invoke-static {v0}, LEdges;->takeI(I)V
    return-void
.end method

.method public static longOfDoubles(Z)V
    .registers 7
    invoke-static {}, LEdges;->longs()[J
    move-result-object v2
    const/4 v0, 1
    aget-wide v0, v2, v0
    if-eqz p0, :a
    invoke-static {}, LEdges;->doubles()[D
    move-result-object v2
    :a
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    invoke-static {v0, v1}, LEdges;->takeJ(J)V
    invoke-static {v0, v1}, LEdges;->takeJ(J)V
    return-void
.end method

# a number copied out of a register that later holds a string
.method public static copyThenString(I)I
    .registers 3
    sget v0, LEdges;->num:I
    if-nez v0, :end
    invoke-static {}, LEdges;->i()I
    move-result v1
    invoke-static {v1}, LEdges;->takeI(I)V
    move v0, v1
    if-nez p0, :end
    const-string v1, "x"
    invoke-static {v1}, LEdges;->takeO(Ljava/lang/Object;)V
    const/4 v0, 3
    const/4 v0, 4
    :end
    return v0
.end method

# two classes meet where one use says what both are
.method public static useTakesOne(ZLjava/lang/CharSequence;)Ljava/lang/CharSequence;
    .registers 4
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0, p1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/CharSequence;)V
    const/4 v1, 1
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->setLength(I)V
    goto :b
    :a
    move-object v0, p1
    :b
    return-object v0
.end method

.method public static copyTakes(ZZLjava/lang/CharSequence;)Ljava/lang/CharSequence;
    .registers 6
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    goto :b
    :a
    const-string v0, "a"
    :b
    invoke-static {v0}, LEdges;->takeO(Ljava/lang/Object;)V
    move-object v1, p2
    if-eqz p1, :c
    move-object v1, v0
    :c
    return-object v1
.end method

.method public static storedInArray(Z[Ljava/lang/CharSequence;I)V
    .registers 4
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    goto :b
    :a
    const-string v0, "a"
    :b
    aput-object v0, p1, p2
    return-void
.end method

.method public static storedInField(ZLEdges;)V
    .registers 3
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    goto :b
    :a
    const-string v0, "a"
    :b
    iput-object v0, p1, LEdges;->text:Ljava/lang/CharSequence;
    return-void
.end method

.method public static storedInStatic(Z)V
    .registers 2
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    goto :b
    :a
    const-string v0, "a"
    :b
    sput-object v0, LEdges;->last:Ljava/lang/CharSequence;
    return-void
.end method

.method public static storedInFilled(Z)[Ljava/lang/CharSequence;
    .registers 2
    if-eqz p0, :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    goto :b
    :a
    const-string v0, "a"
    :b
    filled-new-array {v0}, [Ljava/lang/CharSequence;
    move-result-object v0
    return-object v0
.end method

# null on both ways, and each kind of use
.method public static nullCopied(ZLjava/lang/Object;)Ljava/lang/Object;
    .registers 5
    const/4 v0, 0
    if-eqz p0, :a
    const/4 v0, 0
    :a
    move-object v1, p1
    if-nez p1, :b
    move-object v1, v0
    :b
    invoke-static {}, LEdges;->i()I
    return-object v1
.end method

.method public static nullObjectD(ZLEdges;)I
    .registers 4
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    goto :b
    :a
    const/4 v0, 0
    :b
    invoke-virtual {v0}, Ljava/lang/Object;->hashCode()I
    move-result v0
    return v0
.end method

.method public static nullObjectE(Z[Ljava/lang/Object;)V
    .registers 4
    if-eqz p0, :a
    invoke-static {}, LEdges;->i()I
    const/4 v0, 0
    goto :b
    :a
    const/4 v0, 0
    :b
    const/4 v1, 1
    aput-object v0, p1, v1
    return-void
.end method

# a cast from a final class to one it is not
.method public static castAcross(Ljava/lang/String;)I
    .registers 2
    check-cast p0, Ljava/lang/Integer;
    invoke-virtual {p0}, Ljava/lang/Integer;->intValue()I
    move-result v0
    return v0
.end method

.method public static castThenCall(Ljava/lang/String;)V
    .registers 3
    move-object v0, p0
    check-cast v0, Ljava/lang/Object;
    invoke-static {}, LEdges;->i()I
    invoke-static {v0}, LEdges;->takeO(Ljava/lang/Object;)V
    return-void
.end method

# an array and a class have only Object in common
.method public static arrayOrBuilder(Z)Ljava/lang/Object;
    .registers 5
    const/4 v1, 0
    if-eqz p0, :a
    const/4 v2, 2
    new-array v0, v2, [Ljava/lang/String;
    const-string v2, "a"
    aput-object v2, v0, v1
    aget-object v2, v0, v1
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    goto :b
    :a
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    :b
    return-object v0
.end method

.method public static arraysThenBuilder(ZZ)Ljava/lang/Object;
    .registers 6
    const/4 v1, 0
    if-eqz p0, :c
    const/4 v2, 2
    if-eqz p1, :a
    new-array v0, v2, [Ljava/lang/String;
    goto :b
    :a
    new-array v0, v2, [Ljava/lang/Integer;
    :b
    aget-object v2, v0, v1
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    goto :d
    :c
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    :d
    return-object v0
.end method

# the register of `this` written with something else
.method public thisThenObject([LEdges;)LEdges;
    .registers 4
    const/4 v0, 0
    aput-object p0, p1, v0
    iget v0, p0, LEdges;->inst:I
    invoke-static {v0}, LEdges;->takeI(I)V
    move-object v1, p0
    invoke-static {}, LEdges;->o()Ljava/lang/Object;
    move-result-object p0
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    return-object v1
.end method

.method public constructor <init>(I)V
    .registers 4
    const/4 v0, 1
    invoke-direct {p0, p1, v0}, LEdges;-><init>(II)V
    invoke-static {}, LEdges;->o()Ljava/lang/Object;
    move-result-object p0
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    return-void
.end method

.method public thisOrText(Z)Ljava/lang/CharSequence;
    .registers 3
    if-eqz p1, :a
    const-string p0, "x"
    goto :b
    :a
    check-cast p0, Ljava/lang/CharSequence;
    :b
    return-object p0
.end method

.method public thisInALoop(I)Ljava/lang/Object;
    .registers 3
    :a
    invoke-static {p0}, LEdges;->takeO(Ljava/lang/Object;)V
    if-lez p1, :b
    const-string p0, "x"
    add-int/lit8 p1, p1, -1
    goto :a
    :b
    return-object p0
.end method

# a short is no byte, a byte is no char
.method public static shortToByte([S[C[BS)V
    .registers 7
    const/4 v0, 0
    aget-short v1, p0, v0
    aput-byte v1, p2, v0
    aget-char v1, p1, v0
    aput-short v1, p0, v0
    aget-byte v1, p2, v0
    aput-char v1, p1, v0
    aget-byte v1, p2, v0
    aput-short v1, p0, v0
    aput-char p3, p1, v0
    return-void
.end method

# the copy is as wide as what it copies
.method public static copyOfWider(IZ)V
    .registers 4
    invoke-static {p0}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
    move-result-object v0
    move-object v1, v0
    if-eqz p1, :a
    invoke-static {}, LEdges;->number()Ljava/lang/Number;
    move-result-object v0
    :a
    invoke-static {v0}, LEdges;->takesNumber(Ljava/lang/Number;)V
    invoke-static {v1}, LEdges;->takesNumber(Ljava/lang/Number;)V
    invoke-static {v1}, LEdges;->takesNumber(Ljava/lang/Number;)V
    return-void
.end method

# a parameter used as the class written to it
.method public static narrowerParam(Ljava/lang/CharSequence;Z)V
    .registers 4
    if-eqz p1, :a
    new-instance p0, Ljava/lang/StringBuilder;
    invoke-direct {p0}, Ljava/lang/StringBuilder;-><init>()V
    const/4 v0, 1
    invoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;
    :a
    invoke-interface {p0}, Ljava/lang/CharSequence;->length()I
    return-void
.end method

# the interface asked for says more than the class both extend
.method public keptA(I)Ljava/lang/Iterable;
    .registers 7
    iget v0, p0, LEdges;->count:I
    add-int/2addr v0, p1
    if-gez v0, :a
    new-instance v2, Ljava/util/ArrayList;
    move-object v3, p0
    check-cast v3, Ljava/lang/Iterable;
    invoke-direct {v2, v3, p1}, Ljava/util/ArrayList;-><init>(Ljava/lang/Iterable;I)V
    goto :b
    :a
    new-instance v2, Ljava/util/LinkedHashSet;
    iget-object v3, p0, LEdges;->list:Ljava/lang/Iterable;
    iget v4, p0, LEdges;->count:I
    invoke-direct {v2, v3, v4, v0}, Ljava/util/LinkedHashSet;-><init>(Ljava/lang/Iterable;II)V
    :b
    check-cast v2, Ljava/util/Collection;
    check-cast v2, Ljava/lang/Iterable;
    return-object v2
.end method

.method public keptB(I)Ljava/util/Collection;
    .registers 7
    iget v0, p0, LEdges;->count:I
    add-int/2addr v0, p1
    if-gez v0, :a
    new-instance v2, Ljava/util/ArrayList;
    move-object v3, p0
    check-cast v3, Ljava/util/Collection;
    invoke-direct {v2, v3, p1}, Ljava/util/ArrayList;-><init>(Ljava/util/Collection;I)V
    goto :b
    :a
    new-instance v2, Ljava/util/LinkedList;
    iget-object v3, p0, LEdges;->list:Ljava/util/Collection;
    iget v4, p0, LEdges;->count:I
    invoke-direct {v2, v3, v4, v0}, Ljava/util/LinkedList;-><init>(Ljava/util/Collection;II)V
    :b
    check-cast v2, Ljava/util/List;
    check-cast v2, Ljava/util/Collection;
    return-object v2
.end method

# one more round to settle for each dimension
.method public static deepElements([[[[[[[[[[[[FI)V
    .registers 20
    move-object/from16 v14, p0
    const/4 v0, 0
    const/4 v13, 0
    const/4 v1, 0
    const/4 v2, 0
    const/4 v3, 0
    const/4 v4, 0
    const/4 v5, 0
    const/4 v6, 0
    const/4 v7, 0
    const/4 v8, 0
    const/4 v9, 0
    const/4 v10, 0
    const/4 v11, 0
    :t
    if-eqz v1, :z
    aget v13, v1, v0
    :z
    move v12, v13
    if-eqz v2, :s1
    aget-object v1, v2, v0
    :s1
    if-eqz v3, :s2
    aget-object v2, v3, v0
    :s2
    if-eqz v4, :s3
    aget-object v3, v4, v0
    :s3
    if-eqz v5, :s4
    aget-object v4, v5, v0
    :s4
    if-eqz v6, :s5
    aget-object v5, v6, v0
    :s5
    if-eqz v7, :s6
    aget-object v6, v7, v0
    :s6
    if-eqz v8, :s7
    aget-object v7, v8, v0
    :s7
    if-eqz v9, :s8
    aget-object v8, v9, v0
    :s8
    if-eqz v10, :s9
    aget-object v9, v10, v0
    :s9
    if-eqz v11, :s10
    aget-object v10, v11, v0
    :s10
    if-eqz v14, :s11
    aget-object v11, v14, v0
    :s11
    add-int/lit8 p1, p1, -1
    if-nez p1, :t
    add-float v12, v13, v13
    invoke-static {v12}, LEdges;->takeF(F)V
    invoke-static {v13}, LEdges;->takeF(F)V
    const/16 v1, 1
    invoke-static {v1}, LEdges;->takeI(I)V
    invoke-static {v1}, LEdges;->takeI(I)V
    const/16 v2, 2
    invoke-static {v2}, LEdges;->takeI(I)V
    invoke-static {v2}, LEdges;->takeI(I)V
    const/16 v3, 3
    invoke-static {v3}, LEdges;->takeI(I)V
    invoke-static {v3}, LEdges;->takeI(I)V
    const/16 v4, 4
    invoke-static {v4}, LEdges;->takeI(I)V
    invoke-static {v4}, LEdges;->takeI(I)V
    const/16 v5, 5
    invoke-static {v5}, LEdges;->takeI(I)V
    invoke-static {v5}, LEdges;->takeI(I)V
    const/16 v6, 6
    invoke-static {v6}, LEdges;->takeI(I)V
    invoke-static {v6}, LEdges;->takeI(I)V
    const/16 v7, 7
    invoke-static {v7}, LEdges;->takeI(I)V
    invoke-static {v7}, LEdges;->takeI(I)V
    const/16 v8, 8
    invoke-static {v8}, LEdges;->takeI(I)V
    invoke-static {v8}, LEdges;->takeI(I)V
    const/16 v9, 9
    invoke-static {v9}, LEdges;->takeI(I)V
    invoke-static {v9}, LEdges;->takeI(I)V
    const/16 v10, 10
    invoke-static {v10}, LEdges;->takeI(I)V
    invoke-static {v10}, LEdges;->takeI(I)V
    const/16 v11, 11
    invoke-static {v11}, LEdges;->takeI(I)V
    invoke-static {v11}, LEdges;->takeI(I)V
    const/16 v12, 12
    invoke-static {v12}, LEdges;->takeI(I)V
    invoke-static {v12}, LEdges;->takeI(I)V
    const/16 v13, 13
    invoke-static {v13}, LEdges;->takeI(I)V
    invoke-static {v13}, LEdges;->takeI(I)V
    return-void
.end method

# seventeen types are accepted, the eighteenth is not
.method public static manyArrays(Z)V
    .registers 3
    const/4 v0, 1
    if-eqz p0, :a
    new-array v0, v0, [[[[[[[Ljava/lang/String;
    goto :b
    :a
    new-array v0, v0, [[[[[[[Ljava/lang/Integer;
    :b
    invoke-static {v0}, LEdges;->take([Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([[Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([[[Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([[[[Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([[[[[Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([[[[[[Ljava/lang/Object;)V
    invoke-static {v0}, LEdges;->take([Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([[Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([[[Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([[[[Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([[[[[Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([[[[[[Ljava/io/Serializable;)V
    invoke-static {v0}, LEdges;->take([Ljava/lang/Cloneable;)V
    invoke-static {v0}, LEdges;->take([[Ljava/lang/Cloneable;)V
    invoke-static {v0}, LEdges;->take([[[Ljava/lang/Cloneable;)V
    invoke-static {v0}, LEdges;->take([[[[Ljava/lang/Cloneable;)V
    invoke-static {v0}, LEdges;->take([[[[[Ljava/lang/Cloneable;)V
    invoke-static {v0}, LEdges;->take([[[[[[[Ljava/io/Serializable;)V
    return-void
.end method

# a copy of a copy is as wide as the first, whichever is looked at first
.method public static copyOfCopyOfWider(IZ)V
    .registers 5
    invoke-static {p0}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
    move-result-object v2
    move-object v1, v2
    if-eqz p1, :a
    invoke-static {}, LEdges;->number()Ljava/lang/Number;
    move-result-object v2
    :a
    invoke-static {v2}, LEdges;->takeN(Ljava/lang/Number;)V
    move-object v0, v1
    if-eqz p1, :b
    invoke-static {v1}, LEdges;->takeN(Ljava/lang/Number;)V
    invoke-static {}, Ljava/lang/Integer;->valueOf()Ljava/lang/Integer;
    move-result-object v1
    :b
    invoke-static {v1}, LEdges;->takeN(Ljava/lang/Number;)V
    invoke-static {v0}, LEdges;->takeN(Ljava/lang/Number;)V
    invoke-static {v0}, LEdges;->takeN(Ljava/lang/Number;)V
    return-void
.end method

# a parameter returned as the class written to it
.method public static narrowerReturned(Ljava/lang/CharSequence;ZZ)Ljava/lang/StringBuilder;
    .registers 4
    if-eqz p1, :a
    new-instance p0, Ljava/lang/StringBuilder;
    invoke-direct {p0}, Ljava/lang/StringBuilder;-><init>()V
    if-eqz p2, :a
    return-object p0
    :a
    invoke-interface {p0}, Ljava/lang/CharSequence;->length()I
    const/4 p0, 0
    return-object p0
.end method

# `this` is still `this` where its register is written with null, or an object made in it
.method public thisOrNew(I)Ljava/lang/Object;
    .registers 4
    const/4 v0, 0
    packed-switch p1, :s
    iget v0, p0, LEdges;->inst:I
    add-int/2addr v0, p1
    iput v0, p0, LEdges;->inst:I
    :e
    return-object p0
    :n
    new-instance p0, LEdges;
    invoke-direct {p0}, LEdges;-><init>()V
    goto :e
    :z
    move-object p0, v0
    goto :e
    :s
    .packed-switch 1
      :n
      :z
    .end packed-switch
.end method

# a parameter too narrow for its register, and a copy that is narrow on one path
.method public static orThenShort(CZ)I
    .locals 1
    or-int/lit8 v0, p0, 1
    move p0, v0
    if-eqz p1, :a
    int-to-short v0, v0
    :a
    return v0
.end method

.method public static copyOfWide(ICZ)I
    .locals 1
    if-eqz p2, :a
    xor-int p1, p0, p1
    :a
    move v0, p1
    if-gez p0, :b
    int-to-byte v0, p0
    :b
    return v0
.end method

.method public static boolThenInt(IZZ)V
    .locals 1
    if-eqz p2, :a
    move p1, p0
    :a
    move v0, p1
    if-gez p0, :b
    sget-boolean v0, LEdges;->flag:Z
    :b
    invoke-static {v0}, LEdges;->takeI(I)V
    return-void
.end method

# an array and a thrown value keep the type their uses take
.method public static copyOfArray([Ljava/lang/Integer;[Ljava/lang/Number;ZZI)V
    .registers 9
    move-object v0, p0
    move-object v1, v0
    if-eqz p2, :a
    move-object v0, p1
    :a
    invoke-static {v0}, LEdges;->na([Ljava/lang/Number;)V
    if-eqz p3, :b
    invoke-static {}, LEdges;->gina()[Ljava/lang/Integer;
    move-result-object v1
    :b
    aget-object v2, v1, p4
    invoke-static {v2}, LEdges;->in(Ljava/lang/Integer;)V
    return-void
.end method

.method public static copyThrown(Ljava/lang/RuntimeException;Ljava/lang/RuntimeException;Ljava/lang/Throwable;ZZ)V
    .registers 8
    move-object v0, p0
    move-object v1, v0
    if-eqz p3, :a
    move-object v0, p2
    :a
    invoke-static {v0}, LEdges;->t(Ljava/lang/Throwable;)V
    if-eqz p4, :b
    move-object v1, p1
    :b
    throw v1
.end method

# a constructor calls the other one first
.method public constructor <init>(BI)V
    .registers 4
    invoke-direct {p0, p2}, LEdges;-><init>(I)V
    if-eqz p2, :a
    add-int/lit8 p1, p1, 1
    :a
    invoke-static {p1}, LEdges;->i(I)V
    return-void
.end method

.method public constructor <init>(BI[I)V
    .registers 5
    invoke-direct {p0, p1}, LEdges;-><init>(I)V
    :a
    if-eqz p2, :c
    add-int/lit8 p1, p1, 1
    invoke-static {p1}, LEdges;->i(I)V
    add-int/lit8 p2, p2, -1
    goto :a
    :c
    return-void
.end method

.method public constructor <init>(CII)V
    .registers 5
    if-eqz p2, :a
    add-int/lit8 p1, p1, 1
    :a
    invoke-direct {p0, p1}, LEdges;-><init>(I)V
    return-void
.end method

# ... or one of two, or in a `try`
.method public constructor <init>(SZ)V
    .registers 4
    if-eqz p2, :a
    invoke-direct {p0, p1}, LEdges;-><init>(I)V
    add-int/lit8 p1, p1, 1
    goto :b
    :a
    invoke-direct {p0, p2}, LEdges;-><init>(I)V
    :b
    invoke-static {p1}, LEdges;->takeI(I)V
    return-void
.end method

.method public constructor <init>(SI)V
    .registers 5
    :s
    invoke-direct {p0, p2}, LEdges;-><init>(I)V
    add-int/lit8 p1, p1, 1
    invoke-static {p1}, LEdges;->takeI(I)V
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    return-void
    :h
    move-exception v0
    invoke-static {p1}, LEdges;->takeI(I)V
    throw v0
.end method

# ... or passed by on one path
.method public constructor <init>(SIZ)V
    .registers 5
    if-nez p3, :a
    invoke-direct {p0, p2}, LEdges;-><init>(I)V
    add-int/lit8 p1, p1, 1
    if-gtz p1, :a
    return-void
    :a
    invoke-static {p1}, LEdges;->takeI(I)V
    const/4 v0, 0
    throw v0
.end method

# ... and the copy casts when its source holds more
.method public static copyOfWiderArray(Z)I
    .registers 5
    invoke-static {}, LEdges;->gia()[Ljava/lang/Integer;
    move-result-object v0
    move-object v1, v0
    if-eqz p0, :a
    invoke-static {}, LEdges;->gna()[Ljava/lang/Number;
    move-result-object v0
    :a
    invoke-static {v0}, LEdges;->na([Ljava/lang/Number;)V
    const/4 v2, 0
    aget-object v2, v1, v2
    invoke-virtual {v2}, Ljava/lang/Integer;->intValue()I
    move-result v2
    return v2
.end method

.method public static copyOfWiderRows(Z)I
    .registers 5
    invoke-static {}, LEdges;->gii()[[I
    move-result-object v0
    move-object v1, v0
    if-eqz p0, :a
    invoke-static {}, LEdges;->go()[Ljava/lang/String;
    move-result-object v0
    :a
    invoke-static {v0}, LEdges;->to([Ljava/lang/Object;)V
    const/4 v2, 0
    aget-object v1, v1, v2
    aget v2, v1, v2
    return v2
.end method

.method public static copyOfWiderThrown(Z)V
    .registers 4
    :s
    invoke-static {}, LEdges;->gre()Ljava/lang/RuntimeException;
    move-result-object v0
    move-object v1, v0
    if-eqz p0, :a
    invoke-static {}, LEdges;->gt()Ljava/lang/Throwable;
    move-result-object v0
    :a
    invoke-static {v0}, LEdges;->t(Ljava/lang/Throwable;)V
    throw v1
    :e
    .catch Ljava/lang/Throwable; {:s .. :e} :h
    :h
    move-exception v0
    return-void
.end method

# a boolean returned as a number, in the register of a float nobody reads
.method public static floatThenFlag(F)I
    .registers 3
    move v0, p0
    invoke-static {}, LEdges;->gz()Z
    move-result v0
    invoke-static {v0}, LEdges;->uz(Z)V
    move v1, p0
    return v0
.end method

# the receiver moved to a low register, twice, with a branch and another
# object's constructor before the call
.method public constructor <init>(BIIZ)V
    .registers 9
    new-instance v2, Ljava/lang/StringBuilder;
    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V
    invoke-static {v2}, LEdges;->takeO(Ljava/lang/Object;)V
    move-object v0, p0
    move-object v1, v0
    if-eqz p4, :b
    invoke-static {p2}, LEdges;->takeI(I)V
    :b
    invoke-direct {v1, p2}, LEdges;-><init>(I)V
    if-eqz p3, :c
    add-int/lit8 p1, p1, 1
    :c
    invoke-static {p1}, LEdges;->takeI(I)V
    return-void
.end method

# its own type is `int`; the copy had the `float` the register held elsewhere
.method public static ownTypeInt(II)I
    .registers 5
    invoke-static {}, LEdges;->i()I
    move-result v1
    if-eqz p0, :c
    invoke-static {}, LEdges;->i()I
    move-result v0
    if-eqz p1, :j
    goto :m
    :c
    invoke-static {}, LEdges;->f()F
    move-result v0
    invoke-static {v0}, LEdges;->takeF(F)V
    goto :j
    :m
    move v1, v0
    :j
    return v1
.end method

# what is thrown through a copy, of a variable thrown itself
.method public static rethrownCopy(Z)V
    .registers 4
    .annotation system Ldalvik/annotation/Throws;
        value = { Ljava/io/IOException; }
    .end annotation
    if-eqz p0, :e
    :a
    invoke-static {}, LEdges;->io()V
    :b
    .catch Ljava/io/FileNotFoundException; {:a .. :b} :h
    return-void
    :h
    move-exception v0
    move-object v1, v0
    if-eqz p0, :j
    throw v1
    :e
    new-instance v0, Ljava/io/EOFException;
    invoke-direct {v0}, Ljava/io/EOFException;-><init>()V
    :j
    throw v0
.end method

.method static io()V
    .registers 0
    .annotation system Ldalvik/annotation/Throws;
        value = { Ljava/io/IOException; }
    .end annotation
    return-void
.end method

# a parameter given another array, a copy of which is read as its own class
.method public static copyOfWiderParam([Ljava/lang/Number;[Ljava/lang/Integer;ZI)V
    .registers 7
    if-eqz p2, :m
    move-object p0, p1
    move-object v1, p0
    if-nez p3, :l
    invoke-static {}, LEdges;->gina()[Ljava/lang/Integer;
    move-result-object v1
    :l
    aget-object v2, v1, p3
    invoke-static {v2}, LEdges;->in(Ljava/lang/Integer;)V
    :m
    invoke-static {p0}, LEdges;->na([Ljava/lang/Number;)V
    return-void
.end method

# the copy of a copy of a wider variable is a parameter, which has the type it is
# declared with
.method public static copyOfWiderToParam(Ljava/lang/Integer;ZI)V
    .registers 7
    if-eqz p1, :k
    invoke-static {p2}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
    move-result-object v0
    move-object v1, v0
    if-nez p2, :a
    invoke-static {}, LEdges;->number()Ljava/lang/Number;
    move-result-object v0
    :a
    invoke-static {v0}, LEdges;->takesNumber(Ljava/lang/Number;)V
    invoke-static {v0}, LEdges;->takesNumber(Ljava/lang/Number;)V
    invoke-static {v1}, LEdges;->takesNumber(Ljava/lang/Number;)V
    move-object p0, v1
    invoke-static {v1}, LEdges;->takesNumber(Ljava/lang/Number;)V
    :k
    invoke-static {p0}, LEdges;->takesNumber(Ljava/lang/Number;)V
    return-void
.end method

# a null for a variable of one class, copied to a parameter of another
.method public static nullToParam(Ljava/lang/String;Ljava/lang/Integer;I)V
    .registers 5
    const/4 v0, 0
    and-int/lit8 v1, p2, 1
    if-eqz v1, :a
    move-object p0, v0
    :a
    and-int/lit8 v1, p2, 2
    if-eqz v1, :b
    move-object p1, v0
    :b
    invoke-static {p0}, LEdges;->s(Ljava/lang/String;)Ljava/lang/String;
    invoke-static {p1}, LEdges;->in(Ljava/lang/Integer;)V
    return-void
.end method
