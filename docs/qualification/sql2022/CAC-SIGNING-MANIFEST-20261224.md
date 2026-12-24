# CAC signing preparation — SQL 0.4.1

The exact unsigned native artifact hashes and CAC/PKCS#11 signing commands are
recorded in `CAC-SIGNING-MANIFEST-20261224.json`. No private key, PIN, CAC
export, trust-root change, or signature bypass was used.

The current Go converter output remains `prototype_partial_native`, so
`scapng-bundle` correctly refuses to create a production `.scapng` bundle.
This is an honest external signing/package gate: the unsigned native archives
are retained only as preparation evidence and were not admitted to Compass.
Once the conversion run is qualified, create the bundle with the pinned schema,
then sign the resulting bundle with the CAC hardware token and verify both the
mathematical signature and published trust root.
