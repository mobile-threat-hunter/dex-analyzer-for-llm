.class public LP;
.super Ljava/lang/Object;

# The call site's return type is `int`; MethodHandle declares Object. Two uses
# keep the result in a local, so its declaration shows which one was taken.
.method public static twice(Ljava/lang/invoke/MethodHandle;I)I
    .registers 4
    invoke-polymorphic {p0, p1}, Ljava/lang/invoke/MethodHandle;->invokeExact([Ljava/lang/Object;)Ljava/lang/Object;, (I)I
    move-result v0
    mul-int v1, v0, v0
    return v1
.end method
