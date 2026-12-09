"""Read-only SCAP source model for the isolated direct-converter experiment.

Public contract: a pinned ZIP -> one XML tree, component-local indexes and
explicit automated-only XCCDF selection. This module emits no NG authoring.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile

DS = 'http://scap.nist.gov/schema/scap/source/1.2'
XCCDF = 'http://checklists.nist.gov/xccdf/1.2'
OVAL = 'http://oval.mitre.org/XMLSchema/oval-definitions-5'
OCIL = 'http://scap.nist.gov/schema/ocil/2'
XLINK = '{http://www.w3.org/1999/xlink}href'


class UnsupportedSource(ValueError):
    """Integrity, reference or admitted-grammar failure; never a partial success."""


XCCDF_RULE_ROLES = frozenset({'full', 'unscored', 'unchecked'})


def effective_xccdf_role(rule, *, override=None):
    """Return the source-faithful effective XCCDF Rule role.

    XCCDF omits the role attribute for the legacy ``full`` meaning. Explicit
    roles are policy metadata and must not be silently coerced to ``full``.
    Invalid or future values fail conversion rather than producing a false
    compliance result.
    """
    raw = rule.get('role') if override is None else override
    if raw is None:
        return 'full'
    ensure(raw in XCCDF_RULE_ROLES, f'unsupported XCCDF Rule role: {raw!r}')
    return raw


def ensure(condition, diagnostic):
    if not condition:
        raise UnsupportedSource(diagnostic)


def local_name(element):
    return element.tag.rsplit('}', 1)[-1]


def attributes(element, allowed):
    unexpected = set(element.attrib) - set(allowed)
    ensure(not unexpected, f'{local_name(element)}: unsupported attributes {sorted(unexpected)}')


def xml_identity(element):
    """Normalized XML identity, not signature canonicalization; ZIP bytes are pinned."""
    return [element.tag, sorted(element.attrib.items()), element.text if not len(element) else None,
            [xml_identity(child) for child in element]]


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()


def benchmark_native_identifier(title, source_filename=None):
    """Return the stable, human-readable Benchmark identity.

    Benchmark IDs are used as content-store keys, report identities and
    result-directory names.  They must therefore be readable without making
    an operator decode a source XML identifier or a collision digest.  The
    original source identity remains in metadata and the conversion trace;
    this function deliberately derives the active native identity from the
    publisher-facing Benchmark name (using the pinned source filename when it
    provides a cleaner product/version spelling).

    Source releases are represented by the Benchmark version, not by a random
    identifier suffix.  If two source packages intentionally publish the same
    useful identity, normal content-store version/supersession handling keeps
    them distinct by package digest.
    """
    ensure(isinstance(title, str) and title.strip(),
           'Benchmark title is required for useful native identity')
    candidate = ''
    if source_filename:
        name = Path(source_filename).name
        name = re.sub(r'(?i)\.zip$', '', name)
        # SCAP 1.4 publisher archives conventionally carry the product name,
        # release, and STIG marker before the SCAP/enhancement suffix.  Keep
        # the product and STIG marker but discard release/enhancement noise.
        match = re.search(r'(?i)(?:^|_)U?_(.+?)(?:_V\d+R\d+)?_STIG(?:_|$)', name)
        if match:
            candidate = match.group(1) + '_STIG'
    if not candidate:
        candidate = re.sub(r'(?i)\s+SCAP\s+Benchmark(?:\s*-.*)?$', '', title.strip())
        candidate = re.sub(r'(?i)\s+Benchmark(?:\s*-.*)?$', '', candidate)
    stem = re.sub(r'[^a-z0-9]+', '-', candidate.lower()).strip('-')
    # Publisher abbreviations are transport/source labels, not useful native
    # Benchmark names.  Keep product names that are meaningful in their own
    # right (for example RHEL, SLES, Cisco and Adobe).
    for prefix in ('can-', 'ms-', 'moz-', 'apple-'):
        if stem.startswith(prefix):
            stem = stem[len(prefix):]
            break
    if stem.startswith('sol-'):
        stem = 'solaris-' + stem[len('sol-'):]
    ensure(stem and re.match(r'^[a-z]', stem),
           'Benchmark has no usable human-readable native identity')
    # The canonical schemas bound identifiers.  Unlike the old source-ID
    # projection, do not append an opaque digest: truncation is only a final
    # defensive bound and collisions are detected by package/content checks.
    return stem[:64].rstrip('-')


def source_native_identifier(source_identity, prefix, suffix=""):
    """Create a stable, source-derived native identity within 0.4.1 bounds.

    The readable stem is only presentation; the digest is over the exact
    source identity so distinct source Benchmarks/platform references cannot
    alias after case/punctuation normalization or truncation.
    """
    ensure(isinstance(source_identity, str) and source_identity,
           'source identity is required for native identifier')
    ensure(re.fullmatch('[a-z]+-', prefix), 'invalid source native identifier prefix')
    ensure(not suffix or re.fullmatch('-[a-z]+', suffix), 'invalid source native identifier suffix')
    token = sha256(source_identity.encode('utf-8')).hexdigest()[:12]
    stem = re.sub('[^a-z0-9]+', '-', source_identity.lower()).strip('-') or 'source'
    budget = 64 - len(prefix) - len(token) - 1 - len(suffix)
    ensure(budget >= 1, 'source native identifier prefix exceeds canonical limit')
    stem = stem[:budget].rstrip('-') or 'source'
    return f'{prefix}{stem}-{token}{suffix}'


def artifact_filename(identifier, kind):
    """Return a bounded, deterministic authoring artifact filename.

    Native IDs remain the canonical references and are retained inside each
    document.  They are deliberately not used verbatim for every filesystem
    member: a long source title combined with a deep content checkout can
    exceed Windows MAX_PATH before the editor or scanner can open the package.
    Preserve short historical names, but compact long Assessment/Rule names
    while retaining the source-class suffix for existing discovery tooling.
    """
    ensure(isinstance(identifier, str) and identifier, 'artifact identifier is required')
    ensure(kind in ('assessment', 'rule'), 'invalid artifact kind')
    filename = identifier + '.json'
    if len(filename) <= 48:
        return filename
    digest_token = sha256(identifier.encode('utf-8')).hexdigest()[:10]
    words = [word for word in identifier.lower().split('-') if word]
    suffix = kind
    if words and words[-1] == suffix:
        words = words[:-1]
    # Keep the most useful source discriminator (normally sv-<number>), the
    # manual/automated variant, and the collision-resistant digest.  The
    # canonical document ID is never changed.
    tail = []
    for marker in ('sv', 'vuln', 'cci'):
        if marker in words:
            index = words.index(marker)
            tail = words[index:index + 2]
            # Preserve the manual/choice discriminator following the source
            # control number when present.
            for word in words[index + 2:]:
                if word in ('manual', 'automated') or word.isdigit():
                    tail.append(word)
            break
    if not tail:
        for word in reversed(words):
            tail.append(word)
            if len(tail) >= 4:
                break
        tail.reverse()
    prefix = kind[0] + '-'
    ending = '-' + digest_token + '-' + suffix + '.json'
    body = '-'.join(tail)
    body_budget = max(0, 48 - len(prefix) - len(ending))
    if len(body) > body_budget:
        body = body[:body_budget].rstrip('-')
    return prefix + body + ending


def native_identifier(element, suffix, title=None):
    title = (title or element.get('comment') or element.findtext(f'{{{XCCDF}}}title') or
             element.findtext(f'{{{OVAL}}}metadata/{{{OVAL}}}title') or local_name(element))
    budget = 64 - len(suffix) - 1
    ensure(budget > 0 and re.fullmatch('[a-z]+', suffix), 'invalid native identifier suffix')
    stem = re.sub('[^a-z0-9]+', '-', title.lower()).strip('-')
    if not stem:
        # Some originals use punctuation-only comments. Keep a readable source
        # descriptor instead of emitting an invalid digest-only native name.
        values = ' '.join(c.text or '' for c in element if local_name(c) == 'value')
        descriptor = local_name(element).replace('_', ' ') + ' ' + values
        stem = re.sub('[^a-z0-9]+', '-', descriptor.lower()).strip('-')[:budget].rstrip('-')
    ensure(stem, 'source has no meaningful native identifier descriptor')
    if len(stem) > budget:
        # Drop grammatical boilerplate before shortening content-bearing words.
        # Negation, subject qualifiers and source version numbers are retained.
        filler = {'a', 'an', 'the', 'must', 'be', 'configured', 'to'}
        stem = '-'.join(word for word in stem.split('-') if word not in filler)
    if len(stem) > budget:
        # Keep both the subject and distinguishing end of a long title.
        # Prefix-only truncation merged separate Rules with shared boilerplate.
        left = stem[:budget // 2].rsplit('-', 1)[0]
        right = stem[-(budget - len(left) - 1):].split('-', 1)[-1]
        stem = left + '-' + right
    return f'{stem}-{suffix}'


class SourceModel:
    def __init__(self, archive_path: Path, expected_sha256: str, *, inventory_broken_references=False,
                 draft_compatibility=False):
        self.inventory_broken_references = inventory_broken_references
        self.draft_compatibility = draft_compatibility
        archive = Path(archive_path).read_bytes()
        ensure(sha256(archive).hexdigest() == expected_sha256, 'source ZIP SHA-256 mismatch')
        self.zip_sha256 = expected_sha256
        self.source_filename = Path(archive_path).name
        with zipfile.ZipFile(archive_path) as package:
            ensure(package.testzip() is None, 'source ZIP CRC failure')
            ensure(len(package.namelist()) == len(set(package.namelist())), 'duplicate ZIP member')
            members = [name for name in package.namelist() if name.endswith('.xml')]
            ensure(len(members) == 1, 'bounded input requires one complete SCAP XML member')
            self.member = members[0]
            raw_xml = package.read(self.member)
        self.xml_sha256 = sha256(raw_xml).hexdigest()
        try:
            self.root = ET.fromstring(raw_xml)  # The only source parse in an invocation.
        except ET.ParseError as error:
            raise UnsupportedSource(f'invalid source XML: {error}') from error
        self.parse_count = 1
        self.index()

    def index(self):
        """Build once; exposed for controlled fault injection in tests only."""
        ensure(self.root.tag == f'{{{DS}}}data-stream-collection', 'not a SCAP collection')
        self.components, self.nodes, self.component_hashes = {}, {}, {}
        self.object_references = Counter()
        for component in self.root.findall(f'{{{DS}}}component'):
            component_id = component.get('id')
            ensure(component_id and component_id not in self.components and len(component) == 1,
                   'duplicate or malformed SCAP component')
            self.components[component_id] = component[0]
            index = {}
            for element in component[0].iter():
                identifier = element.get('id')
                if identifier:
                    ensure(identifier not in index, f'duplicate ID inside component {component_id}: {identifier}')
                    index[identifier] = element
                if element.get('object_ref'):
                    self.object_references[component_id, element.get('object_ref')] += 1
                if element.tag == f'{{{OVAL}}}object_reference':
                    self.object_references[component_id, (element.text or '').strip()] += 1
            self.nodes[component_id] = index
            self.component_hashes[component_id] = digest(xml_identity(component[0]))
        streams = self.root.findall(f'{{{DS}}}data-stream')
        ensure(len(streams) == 1 and streams[0].get('scap-version') == '1.4', 'one SCAP 1.4 stream required')
        references = list(streams[0].iter(f'{{{DS}}}component-ref'))
        self.references = {reference.get('id'): reference for reference in references}
        ensure(all(self.references) and len(references) == len(self.references), 'duplicate/missing component-ref ID')
        checklists = streams[0].findall(f'{{{DS}}}checklists/{{{DS}}}component-ref')
        ensure(len(checklists) == 1, 'one checklist required')
        self.checklist = checklists[0]
        self.benchmark_component = self.component_for_reference(self.checklist.get('id'))
        self.benchmark = self.components[self.benchmark_component]
        ensure(self.benchmark.tag == f'{{{XCCDF}}}Benchmark', 'checklist does not resolve to XCCDF 1.2')
        # Decision21 is a diagnostic policy, independent of opt-in all_exist
        # or external-Input drafting. Follow only exact named original chains;
        # requested missing/ambiguous targets remain errors, never guessed.
        from v04_draft_compatibility import resolve_draft_catalog
        self.catalog, self.catalog_errors, self.catalog_warnings = resolve_draft_catalog(self)
        self.parents = {child: parent for parent in self.benchmark.iter() for child in parent}
        self.rules = {rule.get('id'): rule for rule in self.benchmark.iter(f'{{{XCCDF}}}Rule')}

    def object_uses(self, component, identifier, kind):
        """Count acquisition edges in one reachable Assessment, not the Benchmark.

        Visit each semantic node once: reusing a Test/Variable does not duplicate
        its acquisition. Distinct consumers and repeated Set operands do count.
        Filter States and their Variable dependencies participate in the walk.
        Identity is component + source ID, never equality of selector payloads.
        Conversion still diagnoses cycles, wrong kinds and unsupported syntax.
        """
        references = {'definition_ref': 'definition', 'test_ref': 'test',
                      'object_ref': 'object', 'state_ref': 'state', 'var_ref': 'variable'}
        counts, visited = Counter(), set()

        def visit(identifier, kind):
            if (kind, identifier) in visited:
                return
            visited.add((kind, identifier))
            node = self.node(component, identifier, kind)
            for child in node.iter():
                edges = [(child.get(attr), target) for attr, target in references.items() if attr in child.attrib]
                if child.tag in (f'{{{OVAL}}}object_reference', f'{{{OVAL}}}filter'):
                    edges.append(((child.text or '').strip(), 'object' if local_name(child) == 'object_reference' else 'state'))
                if node.tag == f'{{{OVAL}#independent}}variable_object' and child.tag == f'{{{OVAL}#independent}}var_ref':
                    edges.append(((child.text or '').strip(), 'variable'))
                for target, target_kind in edges:
                    if target_kind == 'object':
                        counts[target] += 1
                    visit(target, target_kind)

        if kind == 'object':
            counts[identifier] += 1  # A focused acquisition also has its caller.
        visit(identifier, kind)
        return counts

    def component_for_reference(self, reference_id):
        ensure(reference_id in self.references, f'unresolved component-ref: {reference_id}')
        href = self.references[reference_id].get(XLINK, '')
        ensure(href.startswith('#') and href[1:] in self.components, f'unresolved/nonlocal component href: {href}')
        return href[1:]

    def node(self, component_id, identifier, kind):
        ensure(identifier in self.nodes[component_id], f'unresolved {kind} in component {component_id}: {identifier}')
        element = self.nodes[component_id][identifier]
        ensure(local_name(element) == kind or local_name(element).endswith('_' + kind), f'wrong reference kind: {identifier}')
        return element

    def automated_check(self, rule):
        """Select OVAL by owner policy; retain OCIL as a non-default alternative.

        XCCDF permits several checks and selector defaults.  The migration
        contract is deterministic: any OVAL check wins over OCIL, an explicit
        default OVAL check wins over an ``automated`` OVAL check, and an OCIL
        only Rule is handled by the manual converter rather than rejected as a
        conversion failure.
        """
        ensure(not rule.findall(f'{{{XCCDF}}}complex-check'), 'XCCDF complex-check unsupported')
        oval, omitted = [], []
        for check in rule.findall(f'{{{XCCDF}}}check'):
            attributes(check, {'system', 'selector'})
            selector, system = check.get('selector', ''), check.get('system')
            if system != OVAL:
                ensure(system == OCIL and selector in ('', 'manual'),
                       'unsupported competing non-OVAL check/selector')
                omitted.append({'system': system, 'selector': selector,
                                'sha256': digest(xml_identity(check)),
                                'source': xml_identity(check)})
                continue
            ensure(selector in ('', 'automated'), f'unsupported OVAL check selector: {selector}')
            references = check.findall(f'{{{XCCDF}}}check-content-ref')
            if self.draft_compatibility or getattr(self, 'native_recovery', False):
                ensure(len(references) == 1 and all(c.tag in {f'{{{XCCDF}}}check-export', f'{{{XCCDF}}}check-content-ref'}
                       for c in check), 'OVAL check-import/result binding or complex check unsupported')
            else:
                ensure(len(check) == 1 and check[0].tag == f'{{{XCCDF}}}check-content-ref',
                       'OVAL check imports/exports unsupported')
            reference = references[0]
            attributes(reference, {'href', 'name'})
            ensure(reference.get('href') in self.catalog, 'unresolved checklist catalog href')
            oval.append((selector, self.catalog[reference.get('href')], reference.get('name'),
                         digest(xml_identity(check)), xml_identity(check)))
        if not oval:
            raise UnsupportedSource('manual-only Rule has no OVAL check')
        defaults = [row for row in oval if row[0] == '']
        candidates = defaults or oval
        ensure(len(candidates) == 1, 'ambiguous default OVAL check')
        _, component_id, definition_id, check_hash, check_identity = candidates[0]
        ensure(len({(row[1], row[2]) for row in oval}) == 1,
               'conflicting OVAL check targets')
        return component_id, definition_id, omitted

    def manual_checks(self, rule):
        """Return OCIL checks in source order for optional manual alternatives."""
        return [check for check in rule.findall(f'{{{XCCDF}}}check')
                if check.get('system') == OCIL and check.get('selector', '') in ('', 'manual')]

    def applicability_condition_id(self, platform):
        """Preserve exact source idrefs when distinct refs normalize identically.

        Ordinary noncolliding source IDs retain their existing native IDs.
        Only a real collision gains a deterministic digest of the *exact*
        source reference, so case and punctuation do not silently alias.
        """
        def base_key(node):
            ref = (node.get('idref') or '').lstrip('#')
            stem = re.sub('[^a-z0-9]+', '-', ref.lower()).strip('-') or 'unnamed'
            key = 'platform-' + stem + '-condition'
            if len(key) > 64:
                # Original long-ID shortening exceeded the 64-character
                # contract. Hash the exact reference and budget every suffix.
                suffix = sha256((node.get('idref') or '').encode('utf-8')).hexdigest()[:12]
                budget = 64 - len('-condition') - len(suffix) - 1
                key = key[:budget].rstrip('-') + '-' + suffix + '-condition'
            return key

        if not hasattr(self, '_applicability_collision_groups'):
            groups = {}
            for item in self.benchmark.iter():
                if item.tag == f'{{{XCCDF}}}platform':
                    groups.setdefault(base_key(item), set()).add(item.get('idref') or '')
            self._applicability_collision_groups = groups
        key = base_key(platform)
        idref = platform.get('idref') or ''
        if len(self._applicability_collision_groups.get(key, ())) <= 1:
            return key
        suffix = sha256(idref.encode('utf-8')).hexdigest()[:12]
        base = key[:-len('-condition')]
        max_stem = 64 - len('-condition') - len(suffix) - 1
        return base[:max_stem].rstrip('-') + '-' + suffix + '-condition'

    def applicability_level(self, item):
        """Preserve one XCCDF item's local platform restriction only.

        XCCDF platform children are a local OR-set; inheritance is represented
        by callers as separate ancestor levels and is never flattened here.
        """
        platforms = list(item.findall(f'{{{XCCDF}}}platform'))
        if not platforms:
            return None
        return {'kind': local_name(item).lower(), 'id': item.get('id'),
                'operator': 'any_of', 'conditions': [
                    {'id': self.applicability_condition_id(platform),
                     'source_idref': platform.get('idref'),
                     'source_sha256': digest(xml_identity(platform))}
                    for platform in platforms]}

    def applicability_context(self, rule):
        levels, item = [], rule
        while True:
            level = self.applicability_level(item)
            if level is not None:
                levels.append(level)
            if item is self.benchmark:
                break
            item = self.parents[item]
        levels.reverse()
        return {'levels': levels, 'effective_operator': 'all_of',
                'note': 'ancestor levels ANDed; platform children within one level ORed'}

    def cpe_check(self, cpe_name):
        """Resolve an exact CPE dictionary check to its named OVAL Definition.

        The source CPE dictionary is authoritative for this binding. We follow
        its exact href and require one datastream component whose ID ends in
        that source member name; we never search by Definition ID alone or
        invent a native CPE predicate.
        """
        CPE = 'http://cpe.mitre.org/dictionary/2.0'
        matches = []
        for root in self.components.values():
            for item in root.iter(f'{{{CPE}}}cpe-item'):
                if item.get('name') != cpe_name:
                    continue
                checks = [child for child in item if child.tag == f'{{{CPE}}}check'
                          and child.get('system') == OVAL]
                ensure(len(checks) == 1, f'CPE identity has {len(checks)} OVAL checks: {cpe_name}')
                check = checks[0]
                href, definition_id = check.get('href'), (check.text or '').strip()
                ensure(href and definition_id, f'CPE identity has incomplete OVAL check: {cpe_name}')
                candidates = [component_id for component_id in self.components
                              if component_id.endswith(href)]
                # Several DISA datastreams contain a stale CPE check href:
                # the href names an older source revision while the embedded
                # component ID carries the revision actually published in the
                # datastream. Resolve that case only when the referenced
                # Definition ID identifies exactly one OVAL component. This is
                # source-graph resolution, not a title/product guess; an
                # ambiguous or absent Definition remains an explicit hold.
                definition_candidates = [component_id for component_id in candidates
                                         if definition_id in self.nodes.get(component_id, {})]
                if len(definition_candidates) == 1:
                    candidates = definition_candidates
                elif len(candidates) != 1:
                    definition_candidates = [component_id for component_id in self.components
                                             if definition_id in self.nodes.get(component_id, {})]
                    if len(definition_candidates) == 1:
                        candidates = definition_candidates
                ensure(len(candidates) == 1,
                       f'CPE OVAL href does not resolve uniquely: {href}')
                component_id = candidates[0]
                self.node(component_id, definition_id, 'definition')
                matches.append((component_id, definition_id, digest(xml_identity(item)),
                                digest(xml_identity(check)), href))
        ensure(len(matches) == 1, f'CPE identity does not resolve uniquely: {cpe_name}')
        return matches[0]

    def cpe_platform_expression(self, source_id):
        """Return the CPE 2.0 Boolean tree without reducing it to names."""
        wanted = source_id.lstrip('#')
        for root in self.components.values():
            for platform in root.iter():
                if local_name(platform) != 'platform' or platform.get('id') != wanted:
                    continue
                logical = next((child for child in platform if local_name(child) == 'logical-test'), None)
                def visit(node):
                    name = local_name(node)
                    if name == 'logical-test':
                        return {'operator': (node.get('operator') or 'AND').upper(),
                                'negate': (node.get('negate') or 'false').lower() == 'true',
                                'operands': [visit(child) for child in node
                                             if local_name(child) in ('logical-test', 'fact-ref', 'check-fact-ref')]}
                    if name in ('fact-ref', 'check-fact-ref'):
                        return {'fact_ref': dict(sorted(node.attrib.items()))}
                    return {'element': name}
                return visit(logical) if logical is not None else None
        return None

    def applicability_catalog(self):
        catalog = {}
    def applicability_catalog(self):
        catalog = {}
        for item in self.benchmark.iter():
            for platform in item.findall(f'{{{XCCDF}}}platform'):
                condition = self.applicability_condition_id(platform)
                source_idref = platform.get('idref') or ''
                kind = 'cpe_platform' if not source_idref.startswith('#') and source_idref.startswith('cpe:') else 'xccdf_platform'
                source = {'kind': kind, 'id': source_idref.lstrip('#'),
                          'sha256': digest(xml_identity(platform)), 'idref': source_idref}
                expression = self.cpe_platform_expression(source_idref)
                if expression is not None:
                    source['cpe_expression'] = expression
                    source['expression_sha256'] = digest(expression)
                previous = catalog.get(condition)
                if previous is not None:
                    ensure(previous['source']['idref'] == source_idref,
                           f'conflicting XCCDF platform condition ID: {condition}')
                    ensure(previous['source'].get('expression_sha256') == source.get('expression_sha256'),
                           f'conflicting CPE expression for reused platform reference: {source_idref}')
                else:
                    catalog[condition] = {'source': source}
        return catalog

    def profile_lineage(self, profile):
        """Resolve XCCDF Profile extends from oldest ancestor to child.

        Inheritance is only admitted in the *source* model; every native
        Profile is a fully flattened disabled Rule-ID list. Fail closed on
        missing parents, duplicate source identities, and cycles.
        """
        profiles = {}
        for candidate in self.benchmark.findall(f'{{{XCCDF}}}Profile'):
            identifier = candidate.get('id')
            ensure(identifier and identifier not in profiles,
                   f'duplicate/missing source Profile ID: {identifier}')
            profiles[identifier] = candidate
        chain, visited = [], set()
        cursor = profile
        while cursor is not None:
            attributes(cursor, {'id', 'extends'})
            identifier = cursor.get('id')
            ensure(identifier and identifier in profiles and profiles[identifier] is cursor,
                   f'unknown source Profile: {identifier}')
            ensure(identifier not in visited, f'Profile inheritance cycle at {identifier}')
            visited.add(identifier)
            chain.append(cursor)
            parent_id = cursor.get('extends')
            if not parent_id:
                break
            ensure(parent_id in profiles, f'Profile {identifier} extends missing Profile {parent_id}')
            cursor = profiles[parent_id]
        return list(reversed(chain))

    def profile_overrides(self, profile):
        """Merge original XCCDF selectors with child-over-parent precedence."""
        overrides = {}
        for layer in self.profile_lineage(profile):
            local = {}
            for child in layer:
                ensure(child.tag in {f'{{{XCCDF}}}{name}'
                                     for name in ('title', 'description', 'select')},
                       'Profile refinement/unsupported source element')
                if child.tag != f'{{{XCCDF}}}select':
                    continue
                attributes(child, {'idref', 'selected'})
                target = child.get('idref')
                ensure(target in self.nodes[self.benchmark_component],
                       f'unresolved Profile idref: {target}')
                ensure(local_name(self.nodes[self.benchmark_component][target]) in ('Group', 'Rule'),
                       'Profile target is not an item')
                ensure(target not in local and child.get('selected') in ('true', 'false'),
                       'repeated/noncanonical Profile selection')
                local[target] = child.get('selected') == 'true'
            # A source child may deliberately reverse any parent selector.
            overrides.update(local)
        return overrides

    def rule_selected(self, rule, profile=None, *, resolved_overrides=None):
        overrides = (resolved_overrides if resolved_overrides is not None else
                     self.profile_overrides(profile) if profile is not None else {})
        selected, item = True, rule
        while item is not self.benchmark:
            ensure(item.get('selected', 'true') in ('true', 'false'), 'noncanonical selected lexical unsupported')
            selected &= overrides.get(item.get('id'), item.get('selected', 'true') == 'true')
            item = self.parents[item]
        return selected
