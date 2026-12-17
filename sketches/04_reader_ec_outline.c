/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
/* ec_mul(R, k, P): R = k*P; ec_add / ec_sub on points; all constant-time. */
if (!ec_point_valid(X)) return -1;           /* on curve, not infinity */
random_scalar(y);                            /* from a hardware or DRBG source */
ec_mul(Y, y, G);       ec_mul(T, w0, N);   ec_add(Y, Y, T);        /* shareV */
ec_mul(T, w0, M);      ec_sub(T, X, T);    ec_mul(Z, y, T);        /* Z = y*(X - w0*M) */
                                                                   /* ec_sub must reject the point at infinity (X = w0*M) */
ec_mul(V, y, L);                                                   /* V = y*L */
transcript_hash(K_main, ctx, id_p, id_v, M, N, X, Y, Z, V, w0);    /* SHA-256 */
