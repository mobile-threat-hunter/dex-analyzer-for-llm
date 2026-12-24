# A class whose superclass no dex here declares, so what that one extends is unknown.
.class public LOrphan;
.super Lmissing/Base;

# the copy of a wider variable is a parameter
.method public static copied(LOrphan;ZI)V
    .registers 6
    if-eqz p1, :k
    invoke-static {}, LOrphan;->orphan()LOrphan;
    move-result-object v0
    move-object p0, v0
    if-nez p2, :a
    invoke-static {}, LOrphan;->base()Lmissing/Base;
    move-result-object v0
    :a
    invoke-static {v0}, LOrphan;->use(Lmissing/Base;)V
    invoke-static {v0}, LOrphan;->use(Lmissing/Base;)V
    :k
    invoke-static {p0}, LOrphan;->use(Lmissing/Base;)V
    return-void
.end method

# the superclass, written to a parameter of the class
.method public static superToParam(LOrphan;ZLmissing/Base;)V
    .registers 4
    if-eqz p1, :a
    move-object p0, p2
    :a
    invoke-static {p0}, LOrphan;->use(Lmissing/Base;)V
    return-void
.end method

# the same, of what a call returns
.method public static callToParam(LOrphan;Z)V
    .registers 3
    if-eqz p1, :a
    invoke-static {}, LOrphan;->base()Lmissing/Base;
    move-result-object p0
    :a
    invoke-static {p0}, LOrphan;->use(Lmissing/Base;)V
    return-void
.end method

# `v1` holds a class that may or may not be an `Orphan`, by way of `v0`
.method public static mayBeOrphan(ZZ)V
    .registers 5
    invoke-static {}, LOrphan;->other()Lmissing/Other;
    move-result-object v0
    move-object v1, v0
    if-eqz p0, :a
    invoke-static {}, LOrphan;->base()Lmissing/Base;
    move-result-object v0
    :a
    invoke-static {v0}, LOrphan;->use(Lmissing/Base;)V
    invoke-static {v0}, LOrphan;->use(Lmissing/Base;)V
    if-eqz p1, :b
    invoke-static {}, LOrphan;->orphan()LOrphan;
    move-result-object v1
    :b
    throw v1
.end method
