# dexllm#118 — a whole-number double is a double. Strict-verify valid.
# java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main a -a 26 double-literals.smali -o double-literals.dex
.class public LDoubles;
.super Ljava/lang/Object;

# smali writes a -0.0 only when a later field has a value
.field public static final WHOLE:D = 3.0
.field public static final BIG:D = 1.0E10
.field public static final HUGE:D = 1.0E300
.field public static final EXPONENT:D = 1.0E17
.field public static final HALF:D = 0.5
.field public static final MINUS_ZERO:D = -0.0

.method public static negZero()D
    .registers 2
    const-wide/high16 v0, -0x8000000000000000L
    return-wide v0
.end method

.method public static negOfZero()D
    .registers 2
    const-wide/16 v0, 0x0
    neg-double v0, v0
    return-wide v0
.end method

# 1 / 2 in int is 0
.method public static ratio()D
    .registers 4
    const-wide/high16 v0, 0x3ff0000000000000L
    const-wide/high16 v2, 0x4000000000000000L
    div-double v0, v0, v2
    return-wide v0
.end method

# 10000000000 is no int
.method public static big()D
    .registers 2
    const-wide v0, 0x4202a05f20000000L
    return-wide v0
.end method

# 1e17: an exponent and no point, so no point is added
.method public static exponent()D
    .registers 2
    const-wide v0, 0x4376345785d8a000L
    return-wide v0
.end method

# 1.0000000000000001e+300: both
.method public static huge()D
    .registers 2
    const-wide v0, 0x7e37e43c8800759cL
    return-wide v0
.end method

.method public static overload()V
    .registers 2
    const-wide/high16 v0, 0x3ff0000000000000L
    invoke-static {v0, v1}, Ljava/lang/String;->valueOf(D)Ljava/lang/String;
    return-void
.end method

.method public static array()[D
    .registers 2
    const/4 v0, 0x2
    new-array v0, v0, [D
    fill-array-data v0, :data
    return-object v0
    nop
    :data
    .array-data 8
        0x4000000000000000L
        -0x8000000000000000L
    .end array-data
.end method

# The BITS 1 are 4.9E-324, not a step of one.
.method public static smallestStep(DI)D
    .registers 6
    const-wide/16 v0, 0x1
    :loop
    add-double/2addr p0, v0
    add-int/lit8 p2, p2, -0x1
    if-gtz p2, :loop
    return-wide p0
.end method

.method public static smallestStepBack(FI)F
    .registers 4
    const/4 v0, 0x1
    :loop
    sub-float/2addr p0, v0
    add-int/lit8 p1, p1, -0x1
    if-gtz p1, :loop
    return p0
.end method

# ... and the number 1 is
.method public static intStep(I)I
    .registers 2
    :loop
    add-int/lit8 p0, p0, 0x1
    if-gtz p0, :loop
    return p0
.end method

.method public static longStep(J)J
    .registers 6
    const-wide/16 v0, 0x1
    :loop
    sub-long/2addr p0, v0
    const-wide/16 v2, 0x0
    cmp-long v2, p0, v2
    if-gtz v2, :loop
    return-wide p0
.end method

.method public static twoSteps(I)I
    .registers 2
    :loop
    add-int/lit8 p0, p0, 0x2
    if-gtz p0, :loop
    return p0
.end method

.method public static orOne(I)I
    .registers 2
    :loop
    or-int/lit8 p0, p0, 0x1
    if-gtz p0, :loop
    return p0
.end method
