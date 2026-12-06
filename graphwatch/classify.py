"""Scoring engine: applies the rule table to a stored page (issue #29)"""

import hashlib
import json
import multiprocessing
import multiprocessing.connection
import os
import sys
import threading
import unicodedata
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

# The files of this package that a page's score is worked out by. A change to
# any of them can change a score, so their bytes are in the fingerprint
SCORING_FILES = ("bip39.py", "classify.py", "decode.py", "rules.py", "telegraph.py")


def scoring_code(package: Path) -> str:
    """One hash of the scoring files as they are on disk in a package folder

    Args:
        package (Path): the folder that holds SCORING_FILES

    Returns:
        str: hex digest; it changes with any byte of any of the files
    """
    digest = hashlib.sha256()
    for name in SCORING_FILES:
        digest.update(name.encode("utf-8"))
        digest.update((package / name).read_bytes())
    return digest.hexdigest()


# The scoring code this process runs. It is read here, above the imports that
# load that code, and never again. A deploy that lands while the process is
# starting can then only leave this hash older than the code that was loaded,
# and an old hash is put right by the next run, which scores every page. Read
# after the imports it could be newer than the code, and old scores would be
# kept under the new code's name for good.
CODE = scoring_code(Path(__file__).parent)

from graphwatch.rules import (  # noqa: E402
    CHAIN_MIN_LINKS,
    DOWNLOAD_BLOCK_MIN_PHRASES,
    EMPTY_BODY_CHARS,
    ENCODED_SHARE,
    FARM_MIN_HOSTS,
    FARM_MIN_LINKS,
    FEED_FOOTER,
    FEED_MAX_LINKS,
    FEW_LINKS_CHARS_PER_LINK,
    FEW_LINKS_MIN_CHARS,
    FILE_INFO_PHRASES,
    HOP_MAX_BODY_CHARS,
    HOP_MAX_LINKS,
    LINK_LIST_MIN_LINKS,
    LINK_LIST_URL_PERCENT,
    LONG_TEXT_CHARS,
    LONG_TEXT_MAX_PAGE_LINKS,
    PRICE_LINK_MIN_PRICES,
    PRICE_LINK_MIN_REPEATS,
    PRICE_PATTERN,
    RULES,
    SITE_LINKS_MIN,
    STUB_MIN_NUMERIC_VALUES,
    TELEGRAM_ONLY_MAX_BODY_CHARS,
    TELEGRAPH_HOP_PATTERN,
    URL_TOKEN_PATTERN,
    URL_TRAILING,
    Hit,
    apply_rules,
    body_of,
    category_scores,
    encoded_share,
    file_info_phrases,
    fold,
    goes_to_telegraph,
    is_account_sheet,
    is_listing,
    is_misnamed_link,
    is_page_link,
    is_page_source,
    is_site_link,
    is_telegram_link,
    is_telegraph_link,
    labels_for,
    link_host,
    numeric_query_values,
    opaque_encoding,
    primary_label,
    recovery_phrase_words,
    score,
)
from graphwatch.telegraph import page_links  # noqa: E402

MIN_TEMPLATE_CHARS = 40
MIN_TEMPLATE_TITLES = 3

# The computed rules: what holds for a page is worked out here, by
# computed_rules, and not by one pattern of the table
TEMPLATED_RULE = "templated_body"
TEMPLATE_SPAM_RULE = "template_spam"
OPAQUE_BODY_RULE = "opaque_body"
TELEGRAM_ONLY_RULE = "telegram_only_links"
LINK_CHAIN_RULE = "telegraph_link_chain"
HOP_RULE = "telegraph_hop"
PRICE_LINK_RULE = "price_list_repeated_link"
LINK_FARM_RULE = "link_farm"
LINK_LIST_RULE = "link_list_body"
STUB_RULE = "affiliate_stub"
EMPTY_BODY_RULE = "empty_body"
LONG_TEXT_RULE = "long_text_no_link"
FEW_LINKS_RULE = "long_text_few_links"
FEED_FOOTER_RULE = "feed_footer"
SITE_LINKS_RULE = "copied_site_links"
DOWNLOAD_BLOCK_RULE = "download_block"
HANDLE_LINK_RULE = "handle_over_outside_link"
RECOVERY_RULE = "recovery_phrase"

# What a link that leads out of Telegraph holds, typed into the body or as an
# href: a scheme, or the Telegram host written without one. A long text with
# either is a page of links and not prose
TELEGRAM_MARKER = "t.me/"
LINK_MARKERS = ("://", TELEGRAM_MARKER)

# A batch smaller than this is scored in the calling process: starting the
# workers and passing the rows across costs more than it saves
POOL_MIN_ROWS = 200


def body_hash(body: str) -> str | None:
    """The sha256 of a body, used to spot one body posted under many titles

    Args:
        body (str): the body text from body_of

    Returns:
        str | None: hex digest, or None if the body is under MIN_TEMPLATE_CHARS
    """
    if len(body) < MIN_TEMPLATE_CHARS:
        return None
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def templated_hashes(
    pairs: Iterable[tuple[str | None, str | None]],
    min_titles: int = MIN_TEMPLATE_TITLES,
) -> set[str]:
    """Find the bodies that were posted under several different titles

    Args:
        pairs (Iterable[tuple[str | None, str | None]]): one (body hash, title)
            per page; pages whose hash is None are ignored
        min_titles (int, optional): how many distinct titles make a template.
            Defaults to MIN_TEMPLATE_TITLES.

    Returns:
        set[str]: the body hashes seen under min_titles or more titles
    """
    titles: dict[str, set[str | None]] = {}
    for digest, title in pairs:
        if digest is None:
            continue
        titles.setdefault(digest, set()).add(title)
    return {digest for digest, seen in titles.items() if len(seen) >= min_titles}


def content_nodes(content: str | None) -> list:
    """The nodes of a stored page, parsed once for everything that reads them

    Args:
        content (str | None): snapshots.content, the page's nodes as JSON

    Returns:
        list: the nodes; empty when there is no content, when it cannot
            be read as JSON, and when it is JSON but not a list
    """
    if not content:
        return []
    try:
        nodes = json.loads(content)
    except (ValueError, RecursionError):
        # json.JSONDecodeError is a ValueError. So is what Python raises for
        # a number of more digits than it will read, and nodes nested too
        # deep to parse end in a RecursionError
        return []
    return nodes if isinstance(nodes, list) else []


def link_targets(content: str | list | None, text: str | None) -> list[str]:
    """The link targets of a page that its text does not already show

    A link's target is stored with the content and is not in the text: the
    page says "Download here" and the address is in the href. Telegraph also
    turns a URL typed into the body into a link to itself; that one is in the
    text already and is left out, so nothing is counted twice. Only targets
    that go somewhere else are kept: /file/abc.jpg is a picture on the page.

    Args:
        content (str | list | None): snapshots.content, the page's nodes as
            JSON, or the nodes from content_nodes when the caller has parsed
            them already
        text (str | None): snapshots.text

    Returns:
        list[str]: the href and src values to show the rules, in page order,
            no repeats
    """
    nodes = content if isinstance(content, list) else content_nodes(content)
    # A target is already shown only if the text has it as a whole word. A
    # plain "is it somewhere in the text" would also hide https://site/a
    # behind a visible https://site/abc.
    shown = set()
    for word in (text or "").split():
        shown.add(word)
        shown.add(word.rstrip(URL_TRAILING))
    targets = []
    for link in page_links({"content": nodes}):
        if not isinstance(link, str) or link in targets or link in shown:
            continue
        if any(marker in link for marker in LINK_MARKERS):
            targets.append(link)
    return targets


def page_anchors(nodes: list) -> tuple[list[str], list[str], int]:
    """Where a page's links lead and what each of them shows

    link_targets leaves out a repeat and a link the text shows, and takes a
    picture's src for a target. The rules that judge a page by where it
    leads need every link once per time it is there, and no picture. The
    nodes are walked once, with a stack, so depth costs nothing, and whoever
    posted the page chose the JSON: a node that is not a dict, attrs that
    are not a dict and an href that is not a string are passed over.

    What a link shows is the text inside its node, the text of the tags in
    it included. A piece of text belongs to the nearest link around it and
    to no other, so a link inside a link has its own words and every piece
    is put away once.

    Args:
        nodes (list): the page's nodes, from content_nodes

    Returns:
        tuple[list[str], list[str], int]: every href that is a string and
            not empty, in page order, repeats kept; the text each of them
            shows, in the same order, "" for a link with none; and how many
            of the hrefs are inside an li
    """
    hrefs = []
    pieces: list[list[str]] = []
    in_list = 0
    # A node, whether it is in a list item, and which link it is inside:
    # that link's place in hrefs, or None
    stack = [(node, False, None) for node in reversed(nodes)]
    while stack:
        node, listed, inside = stack.pop()
        if isinstance(node, str):
            if inside is not None:
                pieces[inside].append(node)
            continue
        if not isinstance(node, dict):
            continue
        listed = listed or node.get("tag") == "li"
        attrs = node.get("attrs")
        if isinstance(attrs, dict):
            href = attrs.get("href")
            if isinstance(href, str) and href:
                inside = len(hrefs)
                hrefs.append(href)
                pieces.append([])
                if listed:
                    in_list += 1
        children = node.get("children")
        if isinstance(children, list):
            # Reversed, so the first child is the next one taken
            stack.extend((child, listed, inside) for child in reversed(children))
    return hrefs, ["".join(words) for words in pieces], in_list


def page_hrefs(nodes: list) -> tuple[list[str], int]:
    """Where a page's links lead: every href, and how many sit in a list item

    The first and the last of what page_anchors gives, for a caller that
    does not read what the links show.

    Args:
        nodes (list): the page's nodes, from content_nodes

    Returns:
        tuple[list[str], int]: every href that is a string and not empty, in
            page order, repeats kept; and how many of them are inside an li
    """
    hrefs, _shown, in_list = page_anchors(nodes)
    return hrefs, in_list


def _links(count: int) -> str:
    return "1 link" if count == 1 else f"{count} links"


def computed_rules(
    body: str,
    templated: str | None = None,
    hrefs=(),
    in_list: int = 0,
    text: str | None = None,
    shown=(),
) -> dict[str, str]:
    """The computed rules that hold for one page, each with its evidence

    Everything it reads is handed to it; it never reads the database. The
    evidence is a count or the name of an encoding, never a piece of the
    page.

    Args:
        body (str): the body text from body_of
        templated (str | None, optional): the page's body hash if that body is
            a template, else None. Defaults to None.
        hrefs (optional): every href of the page from page_anchors, repeats
            kept. Defaults to none.
        in_list (int, optional): how many of the hrefs sit in a list item,
            from page_anchors. Defaults to 0.
        text (str | None, optional): snapshots.text, for the two rules that
            look for fixed words in it: the phrases of download_block and the
            line of feed_footer. Defaults to None, and neither holds.
        shown (optional): the text each href shows, in the order of hrefs,
            from page_anchors. Defaults to none, and no link is judged by
            its words.

    Returns:
        dict[str, str]: rule name to evidence, for the rules that hold
    """
    held = {}
    if templated is not None:
        # One fact, two rules: a penalty for the resolver score and a label
        # of its own
        held[TEMPLATED_RULE] = f"body {templated[:12]}"
        held[TEMPLATE_SPAM_RULE] = f"body {templated[:12]}"
    stripped = body.strip()
    encoding = opaque_encoding(body)
    if encoding is not None:
        # The run is counted without the line breaks an encoder wrapped it at
        in_run = sum(len(piece) for piece in stripped.split())
        held[OPAQUE_BODY_RULE] = f"{in_run:,} characters of {encoding}"

    # Where the page leads. A link out carries a scheme; a relative link
    # stays on Telegraph
    outward = {href for href in hrefs if "://" in href}
    # A reference list keeps its links in list items; a dump does not
    mostly_listed = in_list * 2 >= len(hrefs)
    if hrefs and len(stripped) <= TELEGRAM_ONLY_MAX_BODY_CHARS and all(is_telegram_link(href) for href in hrefs):
        held[TELEGRAM_ONLY_RULE] = _links(len(hrefs))
    to_pages = sum(1 for href in hrefs if is_page_link(href))
    if to_pages >= CHAIN_MIN_LINKS and to_pages * 2 >= len(hrefs):
        held[LINK_CHAIN_RULE] = f"{to_pages} of {len(hrefs)} links"
    if (
        1 <= len(hrefs) <= HOP_MAX_LINKS
        and len(stripped) <= HOP_MAX_BODY_CHARS
        and all(is_telegraph_link(href) for href in hrefs)
    ):
        held[HOP_RULE] = _links(len(hrefs))
    elif TELEGRAPH_HOP_PATTERN.match(stripped):
        held[HOP_RULE] = "the body is one address"
    # The other way into price_list, which a pattern cannot count: half the
    # prices, over one link out that the page repeats. The $ is looked for
    # first, as the gate of price_list does, and the links are counted only
    # on a page that has it
    if len(hrefs) >= PRICE_LINK_MIN_REPEATS and "$" in stripped:
        repeats = max(Counter(href for href in hrefs if "://" in href).values(), default=0)
        if repeats >= PRICE_LINK_MIN_REPEATS:
            prices = sum(1 for _price in PRICE_PATTERN.finditer(stripped))
            if prices >= PRICE_LINK_MIN_PRICES:
                held[PRICE_LINK_RULE] = f"{prices} prices, one link {repeats} times"
    if len(outward) >= FARM_MIN_LINKS and not mostly_listed:
        hosts = {link_host(href) for href in outward} - {""}
        if len(hosts) >= FARM_MIN_HOSTS:
            held[LINK_FARM_RULE] = f"{len(outward)} links to {len(hosts)} sites"
    if len(outward) >= LINK_LIST_MIN_LINKS and not mostly_listed:
        in_urls = sum(len(url) for url in URL_TOKEN_PATTERN.findall(stripped))
        # A body with no address in it is not a body of links: with no text
        # at all, none of nothing would be the whole of it
        if in_urls and in_urls * 100 >= LINK_LIST_URL_PERCENT * len(stripped):
            held[LINK_LIST_RULE] = f"{len(outward)} links"
    if len(stripped) < EMPTY_BODY_CHARS and len(hrefs) == 1 and "://" in hrefs[0]:
        href = hrefs[0]
        numbers = numeric_query_values(href)
        if numbers >= STUB_MIN_NUMERIC_VALUES and not is_telegram_link(href) and not goes_to_telegraph(href):
            held[STUB_RULE] = f"{numbers} numeric values"

    # The text, title and description included, folded once for the two
    # rules that look for fixed words in it: the phrases of download_block
    # here, and the line of feed_footer further down
    folded = fold(text) if text else ""
    phrases = file_info_phrases(folded)
    if phrases >= DOWNLOAD_BLOCK_MIN_PHRASES:
        held[DOWNLOAD_BLOCK_RULE] = f"{phrases} of {len(FILE_INFO_PHRASES)} phrases"
    # What a link shows against where it leads: a name on Telegram for its
    # words, and some other site behind them
    misnamed = sum(1 for href, words in zip(hrefs, shown) if is_misnamed_link(href, words))
    if misnamed:
        held[HANDLE_LINK_RULE] = _links(misnamed)
    # The evidence is how long the run is. No word of it is kept
    in_phrase = recovery_phrase_words(body)
    if in_phrase:
        held[RECOVERY_RULE] = f"{in_phrase} words"

    if len(stripped) < EMPTY_BODY_CHARS:
        held[EMPTY_BODY_RULE] = f"{len(stripped)} characters"
    # A picture's src is not among the hrefs, and a relative link to another
    # Telegraph page has no marker: neither makes a long text a page of links.
    # A link or two to other Telegraph pages is the next chapter; more is not
    has_link = any(marker in body for marker in LINK_MARKERS) or any(
        marker in href for href in hrefs for marker in LINK_MARKERS
    )
    site_links = sum(1 for href in hrefs if is_site_link(href))
    copied = site_links >= SITE_LINKS_MIN
    # What both rules about long text refuse: an encoded body, a listing,
    # page source, a sheet of accounts and a page of links to other pages,
    # whether they are written as a path or with the host (to_pages counts
    # the paths only). Worked out only for a body long enough for one of them
    long_text = (
        len(body) > LONG_TEXT_CHARS
        and sum(1 for href in hrefs if is_telegraph_link(href)) <= LONG_TEXT_MAX_PAGE_LINKS
        and encoded_share(body) < ENCODED_SHARE
        and not is_listing(body)
        and not is_page_source(body)
        and not is_account_sheet(body)
    )
    # A page of dead site links is an article, not prose
    if long_text and not has_link and not copied:
        held[LONG_TEXT_RULE] = f"{len(body):,} characters"
    # long_text has asked for more than LONG_TEXT_CHARS already, and an
    # article starts no lower. With no marker anywhere there is no link to
    # count, so has_link saves the search
    if long_text and has_link and len(body) > FEW_LINKS_MIN_CHARS:
        # Every link out once, behind a word or typed into the body. The full
        # stop or the bracket a sentence puts behind a typed address is not
        # part of it, so it is taken off both before they are compared
        links = {href.rstrip(URL_TRAILING) for href in hrefs if any(marker in href for marker in LINK_MARKERS)}
        links.update(url.rstrip(URL_TRAILING) for url in URL_TOKEN_PATTERN.findall(body))
        if links and len(body) >= FEW_LINKS_CHARS_PER_LINK * len(links):
            # A link to Telegram, in either place, makes the page an advert's
            # shape. The host decides for a link, and t.me/ typed with no
            # scheme is not found as an address, so the body is asked for it
            to_telegram = TELEGRAM_MARKER in body or any(
                TELEGRAM_MARKER in link or is_telegram_link(link) for link in links
            )
            if not to_telegram:
                held[FEW_LINKS_RULE] = f"{len(body):,} characters, {_links(len(links))}"
    if FEED_FOOTER in folded and len(outward) <= FEED_MAX_LINKS:
        held[FEED_FOOTER_RULE] = _links(len(outward))
    if copied:
        held[SITE_LINKS_RULE] = _links(site_links)
    return held


def classify_page(
    title: str | None,
    description: str | None,
    text: str | None,
    computed: dict[str, str] | None = None,
    rules=RULES,
    links=(),
) -> list[Hit]:
    """Every rule hit for one page: the pattern rules plus the computed ones

    Args:
        title (str | None): snapshots.title
        description (str | None): snapshots.description
        text (str | None): snapshots.text
        computed (dict[str, str] | None, optional): the computed rules that
            hold for the page, name to evidence, from computed_rules.
            Defaults to None, which is none of them.
        rules (optional): the rules to apply. Defaults to RULES.
        links (optional): the page's link targets from link_targets, for the
            rules that read the page field. Defaults to none.

    Returns:
        list[Hit]: hits in table order; score() of this list is the resolver
            score and category_scores() gives every category's
    """
    hits = apply_rules(title, description, text, rules, links)
    if computed:
        for rule in rules:
            if rule.where == "computed" and rule.name in computed:
                hits.append(Hit(rule, computed[rule.name]))
        order = {rule.name: position for position, rule in enumerate(rules)}
        hits.sort(key=lambda hit: order[hit.rule.name])
    return hits


def fingerprint(threshold: int, code: str = CODE) -> str:
    """One hash of everything a stored score depends on besides its own page

    The scoring code this process loaded, the threshold, and the Python and
    Unicode versions, which decide what a pattern matches. cli.run_classify
    stores it when it has scored every page. While it stays the same, a page
    that has a score would get the same score again and is not scored again.
    An edit to a comment in one of the files changes it too; the cost is one
    night of scoring every page.

    Args:
        threshold (int): the score a page is flagged and a category is a
            label at
        code (str, optional): the hash of the scoring files. Defaults to
            CODE, the files this process loaded.

    Returns:
        str: hex digest
    """
    parts = f"code={code} threshold={threshold} python={sys.version} unicode={unicodedata.unidata_version}"
    return hashlib.sha256(parts.encode("utf-8")).hexdigest()


def score_snapshot(item: tuple, templated: frozenset[str], threshold: int) -> tuple:
    """Everything classify stores for one snapshot

    A function of its arguments and of the rule table only: it reads nothing
    else and writes nothing, so it gives the same answer in a worker process
    as in the caller.

    Args:
        item (tuple): snapshot id, page id, then the snapshot's title,
            description, text and content
        templated (frozenset[str]): tonight's templated body hashes, from
            templated_hashes
        threshold (int): flag at this score or above, and label a category
            at it

    Returns:
        tuple: snapshot id, page id, the resolver score, whether it is
            flagged, the body hash, the hits as (rule, weight, evidence,
            matches) and the labels as (category, score, assigned,
            is_primary). A category that scored 0 gets no label row, so a row
            with assigned False is a near miss or an excluded page.
    """
    snapshot_id, page_id, title, description, text, content = item
    body = body_of(title, description, text)
    digest = body_hash(body)
    # The content is parsed once, for the two things read out of it
    nodes = content_nodes(content)
    # The addresses behind the page's links, which its text does not show
    links = link_targets(nodes, text)
    # and every link as it stands, with what it shows, for the rules about
    # where the page leads
    hrefs, shown, in_list = page_anchors(nodes)
    computed = computed_rules(body, digest if digest in templated else None, hrefs, in_list, text, shown)
    hits = classify_page(title, description, text, computed, links=links)
    # The resolver verdict, as before the categories existed
    total = score(hits)
    stored_hits = [
        (hit.rule.name, hit.rule.weight, hit.evidence, hit.matches) for hit in hits
    ]
    by_category = category_scores(hits)
    labels = labels_for(by_category, threshold)
    primary = primary_label(labels)
    stored_labels = [
        (category, value, category in labels, category == primary)
        for category, value in by_category.items()
        if value != 0
    ]
    return snapshot_id, page_id, total, total >= threshold, digest, stored_hits, stored_labels


# What a worker process was started with: see _start_worker
_WORKER: dict = {}


def _stop_with_the_parent() -> None:
    """Ends this worker when the process that started it is gone

    A worker waits on a pipe for its next batch. If the parent is killed
    (kill, or the kernel out of memory) nothing closes that pipe, and the
    worker would wait on it until the machine is restarted.
    """
    parent = multiprocessing.parent_process()
    if parent is None:
        return
    multiprocessing.connection.wait([parent.sentinel])
    os._exit(1)


def _start_worker(templated: frozenset[str], threshold: int, expected: str) -> None:
    """Runs once in each worker process, before it scores anything"""
    threading.Thread(target=_stop_with_the_parent, daemon=True).start()
    if fingerprint(threshold) != expected:
        # The worker loaded the code from disk after the caller did. If a
        # deploy landed in between, the two would score differently
        raise RuntimeError("a worker loaded other scoring code than the process that started it")
    _WORKER["templated"] = templated
    _WORKER["threshold"] = threshold


def _score_in_worker(item: tuple) -> tuple:
    return score_snapshot(item, _WORKER["templated"], _WORKER["threshold"])


class Scorer:
    """Scores batches of snapshots, in this process or spread over several

    Scoring is regex work and keeps one CPU busy; a second process uses a
    second CPU. The workers only score. Each is started as a fresh Python
    (spawn, the same on every Python version), imports the rules itself and
    is handed plain tuples, so none of them ever holds the database
    connection: reading and writing stay with the caller. The workers are
    started by the first batch big enough to be worth it.

    Use it in a with statement, which stops the workers at the end.
    """

    def __init__(self, templated: Iterable[str], threshold: int, workers: int = 1):
        self.templated = frozenset(templated)
        self.threshold = threshold
        self.workers = max(1, workers)
        self._pool: ProcessPoolExecutor | None = None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=True, cancel_futures=True)
            self._pool = None

    def score(self, items: list[tuple]) -> list[tuple]:
        """Score a batch

        Args:
            items (list[tuple]): one tuple per snapshot, as score_snapshot takes

        Returns:
            list[tuple]: what score_snapshot gives for each, in the same order
        """
        if self.workers == 1 or len(items) < POOL_MIN_ROWS:
            return [score_snapshot(item, self.templated, self.threshold) for item in items]
        if self._pool is None:
            self._pool = ProcessPoolExecutor(
                max_workers=self.workers,
                mp_context=multiprocessing.get_context("spawn"),
                initializer=_start_worker,
                initargs=(self.templated, self.threshold, fingerprint(self.threshold)),
            )
        # A few chunks per worker, so one slow page does not leave the others idle
        chunk = max(1, len(items) // (self.workers * 4))
        return list(self._pool.map(_score_in_worker, items, chunksize=chunk))
