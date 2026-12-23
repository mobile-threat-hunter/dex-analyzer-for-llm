# Control flow a single pass over the graph cannot nest: dexllm#114 #116 #142
# #143 #144 #145 #146. Every method is a pattern of `R.m(n)` marks and of
# `R.t()` / `R.n()` decisions (`R.f = n` is a mark no handler in the file can
# see throw), so tests/test_regions.py can run the bytecode
# and the rendered Java on the same inputs and compare what they do.
.class public LRegions;
.super Ljava/lang/Object;

# static { }: a handler runs the initializer's own exit code (dexllm#116)
.method static constructor <clinit>()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :out
    const/4 v0, 0x3
    sput v0, LR;->f:I
    return-void
    :h
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    goto :out
.end method

# a handler that only rethrows, whose exception the next one keeps: what
# try-with-resources compiles to
.method public static keptException()V
    .registers 3
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/lang/Throwable; {:s .. :e} :h
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    :t
    throw v1
    :u
    .catch Ljava/lang/Throwable; {:t .. :u} :k
    :k
    move-exception v2
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    throw v1
.end method

# case 1 is reached through an `if` arm of case 0 (dexllm#142)
.method public static ifArmNextCase()V
    .registers 2
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c0
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :c1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c2
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    :end
    return-void
    :sw
    .packed-switch 0x0
        :c0
        :c1
        :c2
    .end packed-switch
.end method

# a loop in case 0 leaves for case 1 and for the end (dexllm#142)
.method public static loopToNextCase()V
    .registers 2
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw
    goto :end
    :c0
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :lx
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :c1
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    goto :c0
    :lx
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c2
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    :end
    return-void
    :sw
    .packed-switch 0x0
        :c0
        :c1
        :c2
    .end packed-switch
.end method

# a switch in case 0 whose cases leave for the outer cases (dexllm#142)
.method public static innerToOuterCase()V
    .registers 2
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw
    goto :end
    :c0
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw2
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    goto :c1
    :i0
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :c2
    :i1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    goto :end
    :c2
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    :end
    const/4 v0, 0x6
    invoke-static {v0}, LR;->m(I)V
    return-void
    :sw
    .packed-switch 0x0
        :c0
        :c1
        :c2
    .end packed-switch
    :sw2
    .packed-switch 0x0
        :i0
        :i1
    .end packed-switch
.end method

# every way out of the inner switch leaves the method (dexllm#143)
.method public static innerDefaultShared()V
    .registers 2
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw
    goto :end
    :c0
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw2
    :i0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    return-void
    :i1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :c1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :end
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    :sw
    .packed-switch 0x0
        :c0
        :c1
    .end packed-switch
    :sw2
    .packed-switch 0x0
        :i0
        :i1
    .end packed-switch
.end method

# a handler with a loop, its try at an enclosing loop's header (dexllm#144)
.method public static handlerLoopInLoop()V
    .registers 2
    :outer
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:outer .. :e} :h
    goto :next
    :h
    move-exception v1
    :l
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :l
    :next
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :outer
    return-void
.end method

# a handler that starts with a loop header (dexllm#145)
.method public static handlerIsLoop()V
    .registers 1
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    goto :out
    :h
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :out
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :h
    :out
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# two handlers run on into one loop (dexllm#146)
.method public static twoHandlersLoop()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h1
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h2
    goto :out
    :h1
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :l
    :h2
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :l
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :l
    :out
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# two handlers run on into one tail that leaves the method (dexllm#146)
.method public static twoHandlersTail()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h1
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h2
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h1
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    goto :l
    :h2
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    :l
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a tail a handler and an `if` arm both take (dexllm#114)
.method public static handlerAndArm()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :tail
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :tail
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a loop's update block shared by a handler and a `continue` (dexllm#114)
.method public static handlerContinues()V
    .registers 2
    :loop
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :out
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :next
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :out
    :h
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :next
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    goto :loop
    :out
    return-void
.end method

# one handler of two tries with uncovered code between them
.method public static sharedHandler()V
    .registers 2
    :s0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e0
    .catch Ljava/io/IOException; {:s0 .. :e0} :h
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :s1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :e1
    .catch Ljava/io/IOException; {:s1 .. :e1} :h
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    throw v1
.end method

# the code after a range's end is not covered, whatever it shares a block with
.method public static uncoveredTail()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a range that covers only the assignment of what is tested after it
.method public static coveredAssignment()V
    .registers 2
    :s
    invoke-static {}, LR;->t()Z
    move-result v0
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    if-eqz v0, :tail
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :tail
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# javac leaves the outer range off what the inner one already catches
.method public static shadowedOuter()V
    .registers 2
    :s0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e0
    .catch Ljava/lang/Exception; {:s0 .. :e0} :outer
    :s1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :e1
    .catch Ljava/lang/Exception; {:s1 .. :e1} :inner
    :s2
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :e2
    .catch Ljava/lang/Exception; {:s2 .. :e2} :outer
    :out
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    :inner
    move-exception v1
    :s3
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    :e3
    .catch Ljava/lang/Exception; {:s3 .. :e3} :outer
    goto :s2
    :outer
    move-exception v1
    const/4 v0, 0x6
    invoke-static {v0}, LR;->m(I)V
    goto :out
.end method

# tries in a row whose empty clauses run on into the next one
.method public static emptyClauses()V
    .registers 1
    :s0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e0
    .catch Ljava/io/IOException; {:s0 .. :e0} :s1
    :s1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :e1
    .catch Ljava/io/IOException; {:s1 .. :e1} :s2
    :s2
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :e2
    .catch Ljava/io/IOException; {:s2 .. :e2} :out
    :out
    return-void
.end method

# a handler of which one part is covered again and another is not
.method public static handlerPartlyCovered()V
    .registers 2
    :s0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e0
    .catch Ljava/io/IOException; {:s0 .. :e0} :h
    .catch Ljava/lang/Exception; {:s0 .. :e0} :g
    return-void
    :h
    move-exception v1
    :s1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :e1
    .catch Ljava/lang/Exception; {:s1 .. :e1} :g
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :g
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a handler inside an outer loop that leaves it, restarts it, or goes on
.method public static handlerLeavesLoops()V
    .registers 2
    :outer
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :out
    :inner
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :inner
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :outer
    :h
    move-exception v1
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :sw
    goto :inner
    :a
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    goto :outer
    :b
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    :out
    return-void
    :sw
    .packed-switch 0x0
        :a
        :b
    .end packed-switch
.end method

# the VM tries the clauses in this order; the first two share the catch-all's
# work, one straight away and one by way of another block
.method public static clauseOrder()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :io
    .catch Ljava/lang/RuntimeException; {:s .. :e} :rt
    .catchall {:s .. :e} :all
    return-void
    :io
    goto :all
    :rt
    move-exception v1
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :out
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :out
    return-void
    :all
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a loop with two entries: no Java statement has this shape
# the call that throws has not written the register its result goes to
.method public static handlerSeesOld()V
    .registers 2
    const/4 v0, 0x1
    :s
    invoke-static {}, LR;->n()I
    move-result v0
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    :after
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    goto :after
.end method

# each call that throws leaves another value; the last one never reaches the handler
.method public static handlerSeesEach()V
    .registers 2
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :s
    const/4 v0, 0x2
    invoke-static {}, LR;->t()Z
    const/4 v0, 0x3
    invoke-static {}, LR;->t()Z
    const/4 v0, 0x4
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    :after
    invoke-static {v0}, LR;->m(I)V
    return-void
    :h
    move-exception v1
    goto :after
.end method

# the last two clauses can never run
.method public static deadClauses()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/lang/RuntimeException; {:s .. :e} :a
    .catch Ljava/lang/RuntimeException; {:s .. :e} :b
    .catch Ljava/lang/Throwable; {:s .. :e} :c
    .catchall {:s .. :e} :b
    return-void
    :a
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :b
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :c
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

.method public static twoEntries()V
    .registers 1
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :b
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :a
    return-void
.end method

# `while (true) { try { ... return; } catch (IOException e) { } }`: the handler
# is where the method starts
.method public static retryAtEntry()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :s
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# some code of the handler has the handler itself for its exceptions
.method public static handlerOfItself()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    return-void
    :h
    move-exception v1
    :s2
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :e2
    .catch Ljava/lang/RuntimeException; {:s .. :e} :h
    .catch Ljava/lang/RuntimeException; {:s2 .. :e2} :h
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# both ways out of the test are one block, and the test makes a call
.method public static testForItsCall()V
    .registers 1
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :a
    :a
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# Nothing in the try can throw, so its handler never runs; the handler and the
# block it goes back to follow each other in a circle.
.method public static handlerNeverRuns()V
    .registers 2
    const/4 v0, 0x0
    invoke-static {v0}, LR;->m(I)V
    :start0
    return-void
    :end0
    :start1
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :second
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :start3
    return-void
    :end3
    :inner
    move-exception v1
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :start3
    goto :start0
    :outer
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :second
    goto :start1
    .catch Ljava/lang/Exception; {:start3 .. :end3} :inner
    .catch Ljava/lang/Throwable; {:start0 .. :end0} :outer
    .catch Ljava/lang/Throwable; {:start1 .. :end3} :outer
.end method

# IOException goes to the last clause's code, past the one for Exception
.method public static clausePast()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :io
    .catch Ljava/lang/Exception; {:s .. :e} :ex
    .catchall {:s .. :e} :all
    return-void
    :io
    goto :all
    :ex
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :all
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# the first clause is empty: it is still the first
.method public static emptyClauseFirst()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :io
    .catch Ljava/lang/Exception; {:s .. :e} :ex
    :after
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    :io
    goto :after
    :ex
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# two values for one use, one from a loop's test and one from its body
.method public static valueOfLoop()V
    .registers 2
    :head
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :done
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :head
    const/4 v1, 0x1
    :out
    invoke-static {v1}, LR;->m(I)V
    return-void
    :done
    const/4 v1, 0x2
    goto :out
.end method

# two tries in one: the first one's clause runs nothing that shows it
.method public static quietInner()V
    .registers 2
    :a0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :a1
    .catch Ljava/lang/RuntimeException; {:a0 .. :a1} :quiet
    .catchall {:a0 .. :a1} :outer
    :b0
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :b1
    .catch Ljava/lang/RuntimeException; {:b0 .. :b1} :loud
    .catchall {:b0 .. :b1} :outer
    return-void
    :quiet
    return-void
    :loud
    move-exception v1
    :c0
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :c1
    .catchall {:c0 .. :c1} :outer
    return-void
    :outer
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a handler that covers its own code, whose Errors another clause gets first
.method public static ownErrorsElsewhere()V
    .registers 3
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    return-void
    :own
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :past
    return-void
    :end
    :past
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :errors
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    .catch Ljava/lang/Throwable; {:s .. :e} :own
    .catch Ljava/lang/Error; {:own .. :end} :errors
    .catch Ljava/lang/Throwable; {:own .. :end} :own
.end method

# the clause runs nothing, and the code after it starts with a test: the block
# falls into its own handler
.method public static handlerIsNext()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    :h
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :out
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :out
    return-void
.end method

# the same with nothing after it but a jump, which is folded away
.method public static emptyHandlerIsNext()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :h
    :h
    goto :after
    :other
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :after
    :s2
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :e2
    .catch Ljava/lang/Exception; {:s2 .. :e2} :other
    return-void
.end method

# a catch-all that only goes to the typed handler before it
.method public static catchAllIntoTyped()V
    .registers 2
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :typed
    .catchall {:s .. :e} :all
    return-void
    :all
    goto :typed
    :typed
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :zero
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :zero
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# one handler twice in a list, another between: two clauses
.method public static handlerTwiceInAList()V
    .registers 3
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    .catch Ljava/io/IOException; {:s .. :e} :shared
    .catch Ljava/lang/Exception; {:s .. :e} :other
    .catch Ljava/lang/Error; {:s .. :e} :shared
    return-void
    :other
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    return-void
    :shared
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    throw v1
.end method

# one handler, and two tries that send it different types
.method public static handlerOfTwoTypes()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :shared
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :c
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :d
    .catch Ljava/lang/RuntimeException; {:c .. :d} :shared
    return-void
    :shared
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# the same, and the handler does not take the exception
.method public static bareHandlerOfTwoTypes()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :shared
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :c
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :d
    .catch Ljava/lang/RuntimeException; {:c .. :d} :shared
    return-void
    :shared
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# a handler of its own code that ends in a test, after another handler
.method public static ownHandlerSecond()V
    .registers 3
    :s
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e
    return-void
    :own
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    if-nez v0, :past
    return-void
    :end
    :past
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    :io
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    .catchall {:s .. :e} :own
    .catch Ljava/io/IOException; {:own .. :end} :io
    .catchall {:own .. :end} :own
.end method

# one handler, and a try that sends it one type and one that sends it two
.method public static handlerOfOneAndTwo()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :shared
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :c
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :d
    .catch Ljava/io/IOException; {:c .. :d} :shared
    .catch Ljava/lang/Error; {:c .. :d} :shared
    .catch Ljava/lang/RuntimeException; {:c .. :d} :other
    return-void
    :other
    move-exception v1
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    return-void
    :shared
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
.end method

# Throwable and a catch-all are one way in
.method public static throwableAndAll()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/lang/Throwable; {:a .. :b} :shared
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :c
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :d
    .catchall {:c .. :d} :shared
    return-void
    :shared
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    throw v1
.end method

# a try the code never comes to names a handler the live one names too: its
# types are not the clause's
.method public static deadTryThenAll()V
    .registers 2
    goto :live
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    return-void
    :live
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :d
    return-void
    :h
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    .catch Ljava/io/IOException; {:a .. :b} :h
    .catchall {:live .. :d} :h
.end method

.method public static deadTryThenTyped()V
    .registers 2
    goto :live
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    return-void
    :live
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :d
    return-void
    :h
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    return-void
    .catch Ljava/io/IOException; {:a .. :b} :h
    .catch Ljava/lang/Error; {:live .. :d} :h
.end method

# a handler inside its own try, for another type: the register holds either
# exception, and the clauses are of two types
.method public static keptAcrossClauses()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :h
    return-void
    :h
    move-exception v1
    :i
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    :j
    .catch Ljava/lang/RuntimeException; {:h .. :j} :h
    if-nez v0, :i
    throw v1
.end method

# the call is made before the write its handler would see
.method public static throwsBeforeTheWrite()V
    .registers 3
    const/4 v0, 0x1
    :a
    invoke-static {}, LR;->n()I
    move-result v1
    const/4 v0, 0x2
    invoke-static {v1}, LR;->m(I)V
    :b
    return-void
    :h
    invoke-static {v0}, LR;->m(I)V
    return-void
    .catch Ljava/lang/Error; {:a .. :b} :h
.end method

.method public static keptAcrossMultiCatch()V
    .registers 3
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :h
    .catch Ljava/lang/Error; {:a .. :b} :h
    return-void
    :h
    move-exception v1
    :i
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    invoke-static {}, LR;->t()Z
    move-result v0
    :j
    .catch Ljava/io/IOException; {:h .. :j} :h
    .catch Ljava/lang/Error; {:h .. :j} :h
    if-nez v0, :i
    throw v1
.end method

# both clauses name the two types, and a multi-catch parameter is final
.method public static keptAcrossMultiCatches()V
    .registers 2
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    .catch Ljava/io/IOException; {:a .. :b} :h
    .catch Ljava/lang/Error; {:a .. :b} :h
    return-void
    :h
    move-exception v1
    :i
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    :j
    .catch Ljava/io/IOException; {:i .. :j} :g
    .catch Ljava/lang/Error; {:i .. :j} :g
    goto :l
    :g
    move-exception v1
    :l
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    throw v1
.end method

# the clauses of the handler's own code, one of them looping back into it, are
# not of a `try` around it
.method public static clauseLoopsInItself()V
    .registers 2
    :a
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :b
    goto :r
    :g
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :r
    :h
    move-exception v1
    invoke-static {}, LR;->t()Z
    move-result v0
    if-eqz v0, :r
    :r
    return-void
    :z
    .catch Ljava/lang/Throwable; {:a .. :b} :g
    .catch Ljava/lang/RuntimeException; {:g .. :z} :h
.end method

# a `case` goes to the handler
.method public static caseIsTheHandler()V
    .registers 1
    :a
    invoke-static {}, LR;->n()I
    move-result v0
    packed-switch v0, :s
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :h
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    return-void
    :z
    nop
    :s
    .packed-switch 0x0
        :h
    .end packed-switch
    .catch Ljava/lang/Throwable; {:a .. :z} :h
.end method

# three handlers, each a way into the loop the others are in: irreducible, and
# DAD's walk writes one as plain code
.method public static caughtNowhere()V
    .registers 2
    :b0
    const/4 v0, 0x1
    invoke-static {v0}, LR;->m(I)V
    :e0
    goto :b0
    :b1
    move-exception v1
    const/4 v0, 0x2
    invoke-static {v0}, LR;->m(I)V
    goto :b0
    :z1
    :b2
    move-exception v1
    const/4 v0, 0x3
    invoke-static {v0}, LR;->m(I)V
    :e2
    goto :b4
    :b3
    move-exception v1
    const/4 v0, 0x4
    invoke-static {v0}, LR;->m(I)V
    const/4 v0, 0x5
    invoke-static {v0}, LR;->m(I)V
    :b4
    goto :b0
    :z4
    .catch Ljava/lang/Exception; {:b0 .. :e0} :b2
    .catch Ljava/lang/Error; {:b1 .. :z1} :b1
    .catch Ljava/lang/RuntimeException; {:b1 .. :z1} :b2
    .catch Ljava/lang/Throwable; {:b1 .. :z1} :b3
    .catch Ljava/lang/RuntimeException; {:b2 .. :e2} :b1
    .catch Ljava/lang/Throwable; {:b2 .. :e2} :b3
    .catch Ljava/lang/Error; {:b3 .. :z4} :b1
    .catch Ljava/io/IOException; {:b3 .. :z4} :b3
.end method
