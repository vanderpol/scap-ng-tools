# Independent native arithmetic float reproduction

This is a manually authored SCAP-NG 0.4.1 package, not converter output. It evaluates a local Variable containing `1 + 1.1` against an authored expected float `2.1`.

The temporary RI diagnostic binary produces a complete collection and FALSE with observed `2.0999999046325684` versus expected `2.1`. This isolates the remaining mismatch from converter lowering; it is tracked in RI issue #440. The run is diagnostic only and uses unsigned development content.
