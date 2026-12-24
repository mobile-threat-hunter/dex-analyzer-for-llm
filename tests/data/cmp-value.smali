# `cmp-*` results used as numbers (dexllm#95).
# Assemble: smali a -a 26 cmp-value.smali
.class public LCmpValue;
.super Ljava/lang/Object;

.method public static f()F
    .registers 1
    const/4 v0, 0
    return v0
.end method

.method public static lessF(FF)I
    .registers 3
    cmpl-float v0, p0, p1
    return v0
.end method

.method public static greaterF(FF)I
    .registers 3
    cmpg-float v0, p0, p1
    return v0
.end method

.method public static lessD(DD)I
    .registers 5
    cmpl-double v0, p0, p2
    return v0
.end method

.method public static greaterD(DD)I
    .registers 5
    cmpg-double v0, p0, p2
    return v0
.end method

.method public static longs(JJ)I
    .registers 5
    cmp-long v0, p0, p2
    return v0
.end method

# a constant operand is of the operand's width
.method public static constant(D)I
    .registers 5
    const-wide/high16 v0, 0x3ff0000000000000L
    cmpg-double v0, p0, v0
    return v0
.end method

# each operand is written twice, so a call stays where it was
.method public static calls(F)I
    .registers 3
    invoke-static {}, LCmpValue;->f()F
    move-result v0
    cmpl-float v0, v0, p0
    return v0
.end method

.method public static twice(JJ)I
    .registers 6
    cmp-long v0, p0, p2
    if-gez v0, :pos
    neg-int v1, v0
    return v1
    :pos
    add-int/lit8 v0, v0, 3
    return v0
.end method

.method public static argument(FF)V
    .registers 3
    cmpg-float v0, p0, p1
    invoke-static {v0}, Ljava/lang/Integer;->toString(I)Ljava/lang/String;
    return-void
.end method

# the form compilers write
.method public static branch(F)I
    .registers 3
    invoke-static {}, LCmpValue;->f()F
    move-result v0
    cmpl-float v0, v0, p0
    if-lez v0, :no
    const/4 v0, 1
    return v0
    :no
    const/4 v0, 0
    return v0
.end method

# the operands of a compare are written twice, and so is all that is folded into them
.method public static chained(JJ)I
    .registers 6
    cmp-long v0, p0, p2
    int-to-long p0, v0
    cmp-long v0, p0, p2
    int-to-long p0, v0
    cmp-long v0, p0, p2
    int-to-long p0, v0
    cmp-long v0, p0, p2
    return v0
.end method

# the `if` that tests it need not come next
.method public static apart(F)I
    .registers 4
    invoke-static {}, LCmpValue;->f()F
    move-result v0
    cmpg-float v0, v0, p0
    const/4 v1, 0
    if-gtz v0, :no
    const/4 v1, 1
    :no
    return v1
.end method
