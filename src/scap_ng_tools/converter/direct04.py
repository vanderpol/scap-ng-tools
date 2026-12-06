"""Focused offline 0.4 converter using an explicit frozen flat schema snapshot.

The audited source engine is staged without semantic edits under _v04_runtime.
Strict --rule conversion and benchmark-wide automatic authoring admission are
qualified separately; legacy compile/verify/draft remain deliberately blocked.
"""

import argparse
from hashlib import sha256
import importlib
import json
from importlib.metadata import PackageNotFoundError, version as installed_version
from pathlib import Path, PurePosixPath
import sys

from scap_ng_tools.contracts.schema_snapshot_v041 import Pinned041SchemaSnapshot


def load_pinned_snapshot(schema_root):
    """Load the sole supported canonical 0.4.1 schema family."""
    return Pinned041SchemaSnapshot(schema_root)


class QualifiedConversionError(ValueError):
    """Requested conversion is outside the explicitly qualified tool scope."""


def load_runtime():
    """Load immutable-source modules in their isolated package-owned directory.

    This transition allows historical absolute imports to remain byte-perfect
    without taking a dependency on the original research repository. Reject an
    already-loaded same-named module from an unrelated source checkout.
    """
    directory = Path(__file__).resolve().parent / '_v04_runtime'
    for name, module in list(sys.modules.items()):
        if name.startswith('v04_') and getattr(module, '__file__', None):
            if Path(module.__file__).resolve().parent != directory:
                raise QualifiedConversionError(f'conflicting external converter module: {name}')
    path = str(directory)
    if path not in sys.path:
        sys.path.insert(0, path)
    engine = importlib.import_module('v04_direct_converter')
    if Path(engine.__file__).resolve().parent != directory:
        raise QualifiedConversionError('loaded converter from an unexpected source path')
    # Keep the provenance-pinned visitor byte-identical. Native 0.4.1-only
    # result-type adaptation is installed in memory at this boundary.
    from .native041_variable_result_type import install
    install(engine)
    # Native 0.4.1 Input/Variable composition; frozen visitor stays byte-identical.
    from .native041_input_expression import install as install_input_expression
    install_input_expression(engine)
    from .native041_input_semantics import install as install_input_semantics
    install_input_semantics()
    from .native041_registry_traversal import install as install_registry_traversal
    install_registry_traversal()
    # Deprecated rpmverifyfile spelling is admitted only through the exact
    # source-XSD-backed alias adapter; dual spellings remain rejected.
    from .native041_rpm_digest_alias import install as install_rpm_digest_alias
    install_rpm_digest_alias(engine)
    return engine


def validate_native_documents(snapshot, documents, *, include_semantic=False):
    """Validate native documents against 0.4.1 structure and optional semantics.

    Focused and benchmark conversion must use the same Assessment semantic
    admission gate.  The flag is explicit because callers that only round-trip
    an already-produced document may intentionally request structural checks.
    """
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError as error:
        raise QualifiedConversionError('install the converter dependencies (jsonschema and referencing)') from error

    resources = {}
    root = snapshot.schema_root
    for path in sorted((*root.glob('*.json'),
                        *(root / 'capability-mappings').rglob('*.json'))):
        document = json.loads(path.read_bytes())
        if '$schema' not in document:
            continue
        resource = Resource.from_contents(document)
        resources[snapshot.manifest()['logical_id_prefix'] +
                  path.relative_to(root).as_posix()] = resource
        if '$id' in document:
            resources[document['$id']] = resource
    registry = Registry().with_resources(resources.items())
    validators = {}
    for name in {kind + '.schema.json' for document in documents.values() for kind in document}:
        schema = json.loads((root / name).read_bytes())
        validators[name] = Draft202012Validator(schema, registry=registry)
    findings = []
    for filename, document in documents.items():
        for kind in document:
            findings.extend(f'{filename}: {error.message}' for error in
                            validators[kind + '.schema.json'].iter_errors(document))
    if findings:
        # Schema validator traversal can expose independent anyOf failures in
        # hash/set-derived order. Keep published blocker diagnostics stable
        # across converter subprocesses and deterministic ledger rebuilds.
        findings = sorted(findings)
        raise QualifiedConversionError('generated authoring failed flat JSON Schema: ' + '; '.join(findings[:8]))
    if include_semantic:
        from ._v04_semantic.validation import document_errors
        semantic_findings = []
        for filename, document in sorted(documents.items()):
            for kind in document:
                if kind == 'assessment':
                    semantic_findings.extend(
                        f'{filename}: {error.message}'
                        for error in document_errors(snapshot, kind, document))
        if semantic_findings:
            semantic_findings = sorted(semantic_findings)
            raise QualifiedConversionError(
                'generated authoring failed 0.4.1 semantic validation: ' +
                '; '.join(semantic_findings[:8]))


def convert_focused(*, schema_root, source, sha256_pin, rule_ids,
                    human_compact=True, native_recovery=False, include_applicability=False,
                    include_xccdf_compatibility=False):
    """Return a verified-structure native document set and original source trace.

    Output provenance may truthfully say schema-validated and source-traced, but
    never independently verified, compiled, or runtime-scanner qualified.
    """
    snapshot = load_pinned_snapshot(schema_root)
    if not rule_ids or len(rule_ids) != len(set(rule_ids)):
        raise QualifiedConversionError('one or more distinct source Rule IDs required')
    if sha256(Path(source).read_bytes()).hexdigest() != sha256_pin:
        raise QualifiedConversionError('original source archive does not match supplied SHA-256')
    engine = load_runtime()
    from v04_direct_scap_source import SourceModel
    mappings = snapshot.supported_mappings(engine.CAPABILITIES)
    previous = engine.load_mappings
    try:
        engine.load_mappings = lambda: mappings
        source_model = SourceModel(Path(source), sha256_pin)
        source_model.native_recovery = native_recovery
        source_model.native_specification_version = snapshot.manifest()['schema_version']
        documents, trace = engine.convert(source_model, list(rule_ids),
                                          human_compact=human_compact,
                                          native_recovery=native_recovery)
    finally:
        engine.load_mappings = previous
    if include_applicability:
        from .applicability import build_applicability
        documents, applicability_trace = build_applicability(
            source_model, documents, {'rules': [
                {'source_rule': binding['source_rule'], 'status': 'manual_only' if binding.get('source_selection_policy') is None else 'converted',
                 'artifacts': sorted(documents)} for binding in trace.get('rules', [])
            ]}, mappings, human_compact=human_compact, native_recovery=native_recovery)
        trace['applicability'] = applicability_trace
    from .native041_function_lowering import lower_assessment_inplace
    from .native041_input_relation import project_input_relation
    try:
        for filename, document in documents.items():
            lower_assessment_inplace(document)
            receipts = project_input_relation(document)
            if receipts:
                trace.setdefault('native_041_input_relation_intersections', {})[filename] = receipts
    except ValueError as error:
        raise QualifiedConversionError('0.4.1 native authoring lowering failed: ' +
                                       str(error)) from error
    validate_native_documents(snapshot, documents, include_semantic=True)
    if include_xccdf_compatibility:
        from .xccdf_compatibility import build_xccdf_compatibility
        trace['xccdf_compatibility'] = build_xccdf_compatibility(source_model, documents, trace)
    return documents, trace


def inventory_benchmark(*, schema_root, source, sha256_pin):
    """Read every source Rule without admitting conversion or proving results."""
    snapshot = load_pinned_snapshot(schema_root)
    if sha256(Path(source).read_bytes()).hexdigest() != sha256_pin:
        raise QualifiedConversionError('original source archive does not match supplied SHA-256')
    engine = load_runtime()
    from v04_direct_scap_source import SourceModel
    mappings = snapshot.supported_mappings(engine.CAPABILITIES)
    previous = engine.load_mappings
    try:
        engine.load_mappings = lambda: mappings
        original = SourceModel(Path(source), sha256_pin,
                               inventory_broken_references=True)
        documents, trace, coverage = engine.convert_benchmark(
            original, inventory_only=True, mappings=mappings)
    finally:
        engine.load_mappings = previous
    if documents or coverage.get('mode') != 'inventory':
        raise QualifiedConversionError('inventory unexpectedly admitted native documents')
    return trace, coverage


def convert_benchmark(*, schema_root, source, sha256_pin, human_compact=True,
                      native_recovery=False, include_applicability=False, applicability_rule_ids=None,
                      include_xccdf_compatibility=False):
    """Admit automated Rules through a pinned, strictly version-local semantic gate.

    Blocked Rules retain original inventory diagnostics. Admitted Rules are
    authoring validated only, never source-proved or scanner-qualified.
    """
    snapshot = load_pinned_snapshot(schema_root)
    if sha256(Path(source).read_bytes()).hexdigest() != sha256_pin:
        raise QualifiedConversionError('original source archive does not match supplied SHA-256')
    engine = load_runtime()
    from v04_direct_scap_source import SourceModel
    from ._v04_semantic.validation import document_errors
    if snapshot.manifest()['schema_version'] != '0.4.1':
        raise QualifiedConversionError('unsupported schema version')
    mappings = snapshot.supported_mappings(engine.CAPABILITIES)
    original = SourceModel(Path(source), sha256_pin, inventory_broken_references=True)
    original.native_recovery = native_recovery
    original.native_specification_version = snapshot.manifest()['schema_version']
    from .native041_function_lowering import lower_assessment_inplace
    from .native041_input_relation import project_input_relation
    from jsonschema import ValidationError
    relation_by_id = {}

    def validate_candidate(kind, document):
        # Translate only candidate native authoring, not the source visitor or
        # original Rule evidence. Each unrepresentable expression blocks its
        # own Rule rather than aborting the entire 65-benchmark run.
        if kind == 'assessment':
            try:
                lower_assessment_inplace(document)
                receipts = project_input_relation(document)
                if receipts:
                    relation_by_id[document['assessment']['id']] = receipts
            except ValueError as error:
                return [ValidationError('0.4.1 native authoring lowering: ' + str(error))]
        return document_errors(snapshot, kind, document)

    documents, trace, coverage = engine.convert_benchmark(
        original, mappings=mappings, human_compact=human_compact,
        validate_document=validate_candidate,
        native_recovery=native_recovery)
    if (coverage.get('mode') != 'automatic' or
            any(row['proof_level'] not in ('none', 'authoring_validated')
                for row in coverage['rules'])):
        raise QualifiedConversionError('unexpected promotion beyond unverified authoring')
    if relation_by_id:
        admitted = {doc['assessment']['id'] for doc in documents.values() if 'assessment' in doc}
        accepted = {name: receipts for name, receipts in sorted(relation_by_id.items())
                    if name in admitted}
        if accepted:
            trace['native_041_input_relation_intersections'] = accepted
    if include_applicability:
        from .applicability import build_applicability
        documents, applicability_trace = build_applicability(
            original, documents, coverage, mappings, human_compact=human_compact,
            native_recovery=native_recovery, rule_ids=applicability_rule_ids)
        trace['applicability'] = applicability_trace
        validate_native_documents(snapshot, documents)
    if include_xccdf_compatibility:
        from .xccdf_compatibility import build_xccdf_compatibility
        trace['xccdf_compatibility'] = build_xccdf_compatibility(original, documents, trace, coverage)
    return documents, trace, coverage


def render_native_documents(snapshot, documents):
    """Validate the actual JSON/YAML payloads before any native file is written."""
    import yaml
    load_runtime()
    from v04_direct_yaml import authoring_yaml
    class UniqueKeys(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if key in result:
                    raise QualifiedConversionError('duplicate key in serialized native YAML')
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    # Validate the generated object graph once before serialization.  Do not
    # rebuild the full schema registry once per document: the pinned snapshot
    # is immutable and ``validate_native_documents`` loads the complete
    # Assessment $ref closure.  Repeating that work for every JSON/YAML member
    # turns a normal full-benchmark conversion into an accidental multi-GB
    # read/CPU workload.
    validate_native_documents(snapshot, documents)
    rendered = {}
    decoded_json_documents = {}
    decoded_yaml_documents = {}
    for name, document in documents.items():
        json_text = json.dumps(document, indent=2, allow_nan=False) + '\n'
        yaml_text = authoring_yaml(document)
        try:
            decoded_json = json.loads(json_text)
            decoded_yaml = yaml.load(yaml_text, Loader=UniqueKeys)
        except (ValueError, yaml.YAMLError) as error:
            raise QualifiedConversionError('invalid serialized native output: ' + name) from error
        if decoded_json != document or decoded_yaml != document:
            raise QualifiedConversionError('serialized native output differs from validated document: ' + name)
        decoded_json_documents[name] = decoded_json
        decoded_yaml_documents[name] = decoded_yaml
        rendered[name] = (json_text, yaml_text)
    # Validate both serialized representations as one batch.  This preserves
    # per-document error paths while amortizing the immutable registry/closure
    # construction across all members.
    validate_native_documents(snapshot, decoded_json_documents)
    validate_native_documents(snapshot, decoded_yaml_documents)
    return rendered


def conversion_identity(snapshot):
    """Record actual source bytes/revisions without inferring release identity."""
    import subprocess
    
    package = Path(__file__).resolve().parents[1]
    root = package.parent.parent
    source_checkout = package.parent.name == 'src' and (root / 'pyproject.toml').is_file()

    def revision(path):
        result = subprocess.run(['git', '-C', str(path), 'rev-parse', 'HEAD'],
                                capture_output=True, text=True)
        return result.stdout.strip() if result.returncode == 0 else None

    checksum = sha256()
    for path in sorted(package.rglob('*')):
        if path.is_file() and path.suffix in ('.py', '.json'):
            checksum.update(path.relative_to(package.parent).as_posix().encode() + b'\0' + path.read_bytes())
    dirty = subprocess.run(['git', '-C', str(root), 'status', '--porcelain', '--', 'src', 'pyproject.toml'],
                           capture_output=True, text=True) if source_checkout else None
    return {'converter_commit': revision(root) if source_checkout else None,
            'converter_source_sha256': checksum.hexdigest(),
            'converter_worktree_dirty': bool(dirty.stdout) if dirty and dirty.returncode == 0 else None,
            'schema_commit': revision(snapshot.schema_root),
            'schema_family_sha256': snapshot.manifest()['assessment_execution_family_sha256'],
            'schema_family_scope': 'assessment_ref_closure',
            'assessment_closure_sha256': snapshot.manifest()['assessment_closure_sha256'],
            'flat_schema_family_sha256': snapshot.manifest()['aggregate_sha256']}


def convert_oval_definition(**arguments):
    """Convert a standalone OVAL Definition through the production visitor.

    No parser, Test whitelist, secondary evaluator or datatype/function
    converter is permitted here. The standalone source adapter validates the
    original XML, then uses the same AssessmentConverter as benchmark Rules.
    """
    from .oval_platform import convert_definition
    return convert_definition(**arguments)


def safe_relative_filename(root, relative):
    filename = PurePosixPath(relative)
    if not relative or filename.is_absolute() or '..' in filename.parts or '\\' in relative:
        raise QualifiedConversionError(f'unsafe converter output path: {relative}')
    target = root.joinpath(*filename.parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise QualifiedConversionError(f'converter path escapes output directory: {relative}')
    return target


def _version_payload():
    try:
        package_version = installed_version('scap-ng-tools')
    except PackageNotFoundError:
        package_version = '0.0.0'
    from scap_ng_tools.converter._v04_semantic import PACK_HASH, OVAL_COMMIT
    from scap_ng_tools.contracts.schema_snapshot_v041 import (
        ASSESSMENT_CLOSURE_SHA256, ASSESSMENT_EXECUTION_FAMILY_SHA256,
        CANONICAL_COMMIT, FLAT_SCHEMA_SHA256, VERSION)
    return {
        'package': 'scap-ng-tools',
        'package_version': package_version,
        'converter_interface': 'scap-ng-convert-v04/1',
        'schema_version': VERSION,
        'canonical_commit': CANONICAL_COMMIT,
        'oval_schema_commit': OVAL_COMMIT,
        'flat_schema_family_sha256': FLAT_SCHEMA_SHA256,
        'assessment_execution_family_sha256': ASSESSMENT_EXECUTION_FAMILY_SHA256,
        'assessment_closure_sha256': ASSESSMENT_CLOSURE_SHA256,
        'semantic_pack_sha256': PACK_HASH,
        'offline_schema_argument': 'required for conversion; --version needs no external files',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='store_true',
                        help='print converter and pinned 0.4.1 contract identity, then exit')
    parser.add_argument('--schema-root', type=Path,
                        help='exact offline SCAP-NG 0.4 checkout or flat schema/ directory')
    parser.add_argument('source', nargs='?', type=Path,
                        help='original source ZIP or standalone OVAL XML')
    parser.add_argument('--source', dest='source_option', type=Path,
                        help='equivalent explicit source path')
    parser.add_argument('--sha256', help='exact SHA-256 of original source ZIP')
    parser.add_argument('--rule', action='append', help='selected source Rule ID; repeatable')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--human-compact', action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument('--oval-definition', help='original OVAL Definition ID in standalone source XML')
    parser.add_argument('--oval-test', help='convert exactly one original OVAL Test and its reachable graph')
    parser.add_argument('--source-commit', help='pinned original source Git commit')
    parser.add_argument('--source-path', help='original XML repository-relative source path')
    parser.add_argument('--recover-native', action='store_true', help='opt into owner-review native recovery candidates')
    parser.add_argument('--include-applicability', action='store_true', help='lower source platform applicability into shared native Assessments')
    parser.add_argument('--include-xccdf-compatibility', action='store_true',
                        help='emit optional XCCDF 1.2 source metadata for legacy Results export')
    for option in ('--verify', '--compile', '--all-rules', '--inventory-only', '--draft'):
        parser.add_argument(option, action='store_true')
    arguments = parser.parse_args()
    if arguments.version:
        print(json.dumps(_version_payload(), sort_keys=True))
        return
    for option in ('schema_root', 'sha256', 'output'):
        if getattr(arguments, option) is None:
            parser.error(f'--{option.replace("_", "-")} is required unless --version is used')
    if (arguments.source is None) == (arguments.source_option is None):
        parser.error('supply exactly one source ZIP (positional or --source)')
    selected_source = arguments.source or arguments.source_option
    if any((arguments.verify, arguments.compile, arguments.draft)):
        parser.error('compile/proof and draft modes are not migrated; '
                     'these modes require separate owner-qualified ports')
    if arguments.inventory_only and arguments.rule:
        parser.error('--inventory-only must not be combined with --rule')
    if sum(bool(x) for x in (arguments.inventory_only, arguments.all_rules, arguments.rule, arguments.oval_definition, arguments.oval_test)) != 1:
        parser.error('select exactly one of --inventory-only, --all-rules, --rule or --oval-definition')
    if (arguments.oval_definition or arguments.oval_test) and not (arguments.source_commit and arguments.source_path):
        parser.error('standalone OVAL requires --source-commit and --source-path')
    if not (arguments.oval_definition or arguments.oval_test) and (arguments.source_commit or arguments.source_path):
        parser.error('--source-commit/--source-path require --oval-definition')
    if (arguments.oval_definition or arguments.oval_test) and (arguments.all_rules or arguments.include_applicability):
        parser.error('standalone OVAL is not benchmark or native-recovery mode')
    if arguments.include_xccdf_compatibility and (arguments.inventory_only or arguments.oval_definition or arguments.oval_test):
        parser.error('--include-xccdf-compatibility requires Benchmark conversion')
    if arguments.output.exists():
        parser.error('output path already exists; refusing overwrite')
    try:
        if arguments.inventory_only:
            trace, coverage = inventory_benchmark(
                schema_root=arguments.schema_root, source=selected_source,
                sha256_pin=arguments.sha256)
            from v04_direct_inventory import coverage_markdown
            arguments.output.mkdir(parents=True, exist_ok=False)
            (arguments.output / 'coverage.json').write_text(
                json.dumps(coverage, indent=2) + '\n', encoding='utf-8')
            (arguments.output / 'coverage.md').write_text(
                coverage_markdown(coverage), encoding='utf-8')
            (arguments.output / 'source-trace.json').write_text(
                json.dumps(trace, indent=2) + '\n', encoding='utf-8')
            print(json.dumps({'source_rules': coverage['summary']['source_rules'],
                              'status': 'INVENTORIED_UNVERIFIED', 'native_documents': 0}))
            return
        if arguments.oval_definition or arguments.oval_test:
            from .oval_platform import convert_test
            if arguments.oval_test:
                documents, trace = convert_test(
                    schema_root=arguments.schema_root, source=selected_source,
                    sha256_pin=arguments.sha256, test_id=arguments.oval_test,
                    source_commit=arguments.source_commit, source_path=arguments.source_path)
            else:
                documents, trace = convert_oval_definition(
                    schema_root=arguments.schema_root, source=selected_source,
                    sha256_pin=arguments.sha256, definition_id=arguments.oval_definition,
                    source_commit=arguments.source_commit, source_path=arguments.source_path)
        elif arguments.all_rules:
            documents, trace, coverage = convert_benchmark(
                schema_root=arguments.schema_root, source=selected_source,
                sha256_pin=arguments.sha256, human_compact=arguments.human_compact,
                native_recovery=arguments.recover_native, include_applicability=arguments.include_applicability,
                include_xccdf_compatibility=arguments.include_xccdf_compatibility)
        else:
            documents, trace = convert_focused(
                schema_root=arguments.schema_root, source=selected_source,
                sha256_pin=arguments.sha256, rule_ids=arguments.rule,
                human_compact=arguments.human_compact, native_recovery=arguments.recover_native,
                include_applicability=arguments.include_applicability,
                include_xccdf_compatibility=arguments.include_xccdf_compatibility)
        snapshot = load_pinned_snapshot(arguments.schema_root)
        rendered = render_native_documents(snapshot, documents)
        targets = {name: safe_relative_filename(arguments.output, name)
                   for name in documents}
        arguments.output.mkdir(parents=True, exist_ok=False)
        for name, (json_text, yaml_text) in rendered.items():
            target = targets[name]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json_text, encoding='utf-8')
            target.with_suffix('.yaml').write_text(yaml_text, encoding='utf-8')
        compatibility = trace.pop('xccdf_compatibility', None)
        if compatibility is not None:
            relative = 'compatibility/xccdf-1.2.json'
            sidecar = safe_relative_filename(arguments.output, relative)
            sidecar.parent.mkdir(parents=True, exist_ok=True)
            compatibility['native_content_binding']['emitted_json_sha256'] = {
                path: sha256(targets[path].read_bytes()).hexdigest() for path in sorted(targets)}
            raw = (json.dumps(compatibility, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
            sidecar.write_bytes(raw)
            trace['xccdf_compatibility_ref'] = {'path': relative, 'sha256': sha256(raw).hexdigest()}
        (arguments.output / 'source-trace.json').write_text(
            json.dumps(trace, indent=2) + '\n', encoding='utf-8')
        if arguments.all_rules:
            from v04_direct_inventory import coverage_markdown
            (arguments.output / 'coverage.json').write_text(
                json.dumps(coverage, indent=2) + '\n', encoding='utf-8')
            (arguments.output / 'coverage.md').write_text(
                coverage_markdown(coverage), encoding='utf-8')
        (arguments.output / 'conversion-scope.json').write_text(json.dumps({
            'schema_version': '0.4.1',
            'conversion_status': 'CONVERTED_UNVERIFIED',
            'structural_validation': 'Draft 2020-12 local pinned schema',
            'independent_semantic_proof': False,
            'scanner_execution': False,
            'compile_and_verify_modes': 'not_migrated',
            'source_sha256': arguments.sha256,
            'rule_ids': arguments.rule,
            'oval_definition': arguments.oval_definition,
            'oval_test': arguments.oval_test,
            'automatic_benchmark_subset': bool(arguments.all_rules),
            'semantic_validation': ('pinned 0.4.1 semantic pack and native semantic gates'
                                    if arguments.all_rules or arguments.oval_definition else 'not independently qualified'),
        }, indent=2) + '\n', encoding='utf-8')
    except (OSError, ValueError) as error:
        raise SystemExit(str(error))
    print(json.dumps({'documents': len(documents), 'source_sha256': arguments.sha256,
                      'source_rules': coverage['summary']['source_rules'] if arguments.all_rules else None,
                      'status': 'CONVERTED_UNVERIFIED', 'schema_validated': True}))


if __name__ == '__main__':
    main()
