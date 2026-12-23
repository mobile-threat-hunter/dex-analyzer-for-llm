# One method per opcode that can throw and is not an invoke, each alone in a
# try whose handler calls h(). See tests/test_throw_in_try.py.
.class public LThrowing;
.super Ljava/lang/Object;
.field public fi:I
.field public static si:I
.method public static native u(I)V
.end method
.field public fj:J
.field public static sj:J
.method public static native u(J)V
.end method
.field public fo:Ljava/lang/Object;
.field public static so:Ljava/lang/Object;
.method public static native u(Ljava/lang/Object;)V
.end method
.field public fz:Z
.field public static sz:Z
.method public static native u(Z)V
.end method
.field public fb:B
.field public static sb:B
.method public static native u(B)V
.end method
.field public fc:C
.field public static sc:C
.method public static native u(C)V
.end method
.field public fs:S
.field public static ss:S
.method public static native u(S)V
.end method
.method public static native h()V
.end method

.method public static const_string()V
    .registers 10
    :try_start
    const-string v0, "text"
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static const_string__jumbo()V
    .registers 10
    :try_start
    const-string/jumbo v0, "text"
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static const_class()V
    .registers 10
    :try_start
    const-class v0, LThrowing;
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static check_cast(Ljava/lang/Object;)V
    .registers 10
    :try_start
    check-cast p0, Ljava/lang/String;
    :try_end
    invoke-static {p0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static instance_of(Ljava/lang/Object;)V
    .registers 10
    :try_start
    instance-of v0, p0, LThrowing;
    :try_end
    invoke-static {v0}, LThrowing;->u(Z)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static array_length([I)V
    .registers 10
    :try_start
    array-length v0, p0
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static new_instance()V
    .registers 10
    :try_start
    new-instance v0, LThrowing;
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static new_array(I)V
    .registers 10
    :try_start
    new-array v0, p0, [I
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static filled_new_array(I)V
    .registers 10
    :try_start
    filled-new-array {p0, p0}, [I
    move-result-object v0
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static filled_new_array__range(II)V
    .registers 10
    :try_start
    filled-new-array/range {p0 .. p1}, [I
    move-result-object v0
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static fill_array_data([I)V
    .registers 10
    :try_start
    fill-array-data p0, :data
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
    :data
    .array-data 4
        1
        2
    .end array-data
.end method

.method public static throw(Ljava/lang/Exception;)V
    .registers 10
    :try_start
    throw p0
    :try_end
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget([II)V
    .registers 10
    :try_start
    aget v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput([III)V
    .registers 10
    :try_start
    aput p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget(LThrowing;)V
    .registers 10
    :try_start
    iget v0, p0, LThrowing;->fi:I
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput(LThrowing;I)V
    .registers 10
    :try_start
    iput p1, p0, LThrowing;->fi:I
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget()V
    .registers 10
    :try_start
    sget v0, LThrowing;->si:I
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput(I)V
    .registers 10
    :try_start
    sput p0, LThrowing;->si:I
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_wide([JI)V
    .registers 10
    :try_start
    aget-wide v0, p0, p1
    :try_end
    invoke-static {v0, v1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_wide([JIJ)V
    .registers 10
    :try_start
    aput-wide p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_wide(LThrowing;)V
    .registers 10
    :try_start
    iget-wide v0, p0, LThrowing;->fj:J
    :try_end
    invoke-static {v0, v1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_wide(LThrowing;J)V
    .registers 10
    :try_start
    iput-wide p1, p0, LThrowing;->fj:J
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_wide()V
    .registers 10
    :try_start
    sget-wide v0, LThrowing;->sj:J
    :try_end
    invoke-static {v0, v1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_wide(J)V
    .registers 10
    :try_start
    sput-wide p0, LThrowing;->sj:J
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_object([Ljava/lang/Object;I)V
    .registers 10
    :try_start
    aget-object v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_object([Ljava/lang/Object;ILjava/lang/Object;)V
    .registers 10
    :try_start
    aput-object p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_object(LThrowing;)V
    .registers 10
    :try_start
    iget-object v0, p0, LThrowing;->fo:Ljava/lang/Object;
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_object(LThrowing;Ljava/lang/Object;)V
    .registers 10
    :try_start
    iput-object p1, p0, LThrowing;->fo:Ljava/lang/Object;
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_object()V
    .registers 10
    :try_start
    sget-object v0, LThrowing;->so:Ljava/lang/Object;
    :try_end
    invoke-static {v0}, LThrowing;->u(Ljava/lang/Object;)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_object(Ljava/lang/Object;)V
    .registers 10
    :try_start
    sput-object p0, LThrowing;->so:Ljava/lang/Object;
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_boolean([ZI)V
    .registers 10
    :try_start
    aget-boolean v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(Z)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_boolean([ZIZ)V
    .registers 10
    :try_start
    aput-boolean p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_boolean(LThrowing;)V
    .registers 10
    :try_start
    iget-boolean v0, p0, LThrowing;->fz:Z
    :try_end
    invoke-static {v0}, LThrowing;->u(Z)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_boolean(LThrowing;Z)V
    .registers 10
    :try_start
    iput-boolean p1, p0, LThrowing;->fz:Z
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_boolean()V
    .registers 10
    :try_start
    sget-boolean v0, LThrowing;->sz:Z
    :try_end
    invoke-static {v0}, LThrowing;->u(Z)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_boolean(Z)V
    .registers 10
    :try_start
    sput-boolean p0, LThrowing;->sz:Z
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_byte([BI)V
    .registers 10
    :try_start
    aget-byte v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(B)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_byte([BIB)V
    .registers 10
    :try_start
    aput-byte p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_byte(LThrowing;)V
    .registers 10
    :try_start
    iget-byte v0, p0, LThrowing;->fb:B
    :try_end
    invoke-static {v0}, LThrowing;->u(B)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_byte(LThrowing;B)V
    .registers 10
    :try_start
    iput-byte p1, p0, LThrowing;->fb:B
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_byte()V
    .registers 10
    :try_start
    sget-byte v0, LThrowing;->sb:B
    :try_end
    invoke-static {v0}, LThrowing;->u(B)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_byte(B)V
    .registers 10
    :try_start
    sput-byte p0, LThrowing;->sb:B
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_char([CI)V
    .registers 10
    :try_start
    aget-char v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(C)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_char([CIC)V
    .registers 10
    :try_start
    aput-char p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_char(LThrowing;)V
    .registers 10
    :try_start
    iget-char v0, p0, LThrowing;->fc:C
    :try_end
    invoke-static {v0}, LThrowing;->u(C)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_char(LThrowing;C)V
    .registers 10
    :try_start
    iput-char p1, p0, LThrowing;->fc:C
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_char()V
    .registers 10
    :try_start
    sget-char v0, LThrowing;->sc:C
    :try_end
    invoke-static {v0}, LThrowing;->u(C)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_char(C)V
    .registers 10
    :try_start
    sput-char p0, LThrowing;->sc:C
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aget_short([SI)V
    .registers 10
    :try_start
    aget-short v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(S)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static aput_short([SIS)V
    .registers 10
    :try_start
    aput-short p2, p0, p1
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iget_short(LThrowing;)V
    .registers 10
    :try_start
    iget-short v0, p0, LThrowing;->fs:S
    :try_end
    invoke-static {v0}, LThrowing;->u(S)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static iput_short(LThrowing;S)V
    .registers 10
    :try_start
    iput-short p1, p0, LThrowing;->fs:S
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sget_short()V
    .registers 10
    :try_start
    sget-short v0, LThrowing;->ss:S
    :try_end
    invoke-static {v0}, LThrowing;->u(S)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static sput_short(S)V
    .registers 10
    :try_start
    sput-short p0, LThrowing;->ss:S
    :try_end
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_int(II)V
    .registers 10
    :try_start
    div-int v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_long(JJ)V
    .registers 10
    :try_start
    div-long v0, p0, p2
    :try_end
    invoke-static {v0, v1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_int__2addr(II)V
    .registers 10
    :try_start
    div-int/2addr p0, p1
    :try_end
    invoke-static {p0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_long__2addr(JJ)V
    .registers 10
    :try_start
    div-long/2addr p0, p2
    :try_end
    invoke-static {p0, p1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_int__lit16(I)V
    .registers 10
    :try_start
    div-int/lit16 v0, p0, 0x1000
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static div_int__lit8(I)V
    .registers 10
    :try_start
    div-int/lit8 v0, p0, 0x7
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_int(II)V
    .registers 10
    :try_start
    rem-int v0, p0, p1
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_long(JJ)V
    .registers 10
    :try_start
    rem-long v0, p0, p2
    :try_end
    invoke-static {v0, v1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_int__2addr(II)V
    .registers 10
    :try_start
    rem-int/2addr p0, p1
    :try_end
    invoke-static {p0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_long__2addr(JJ)V
    .registers 10
    :try_start
    rem-long/2addr p0, p2
    :try_end
    invoke-static {p0, p1}, LThrowing;->u(J)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_int__lit16(I)V
    .registers 10
    :try_start
    rem-int/lit16 v0, p0, 0x1000
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method

.method public static rem_int__lit8(I)V
    .registers 10
    :try_start
    rem-int/lit8 v0, p0, 0x7
    :try_end
    invoke-static {v0}, LThrowing;->u(I)V
    return-void
    :handler
    move-exception v0
    invoke-static {}, LThrowing;->h()V
    return-void
    .catchall {:try_start .. :try_end} :handler
.end method
