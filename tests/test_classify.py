"""Tests for graphwatch.classify, the scoring engine (issue #29, shapes for #32).

Known shapes flag, benign shapes do not. Positive examples are the actor's
Hello pages (the Hello-10-17-154 fixture and title shapes from the night-1
database, held_out = 0). Nothing here reads a held-out page from known.txt.
"""

import ast
import base64
import hashlib
import json
import shutil
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace

import pytest

import graphwatch.classify
from graphwatch.bip39 import ENGLISH, ENGLISH_SHA256
from graphwatch.classify import (
    CODE,
    SCORING_FILES,
    body_hash,
    body_of,
    classify_page,
    computed_rules,
    content_nodes,
    fingerprint,
    link_targets,
    page_anchors,
    page_hrefs,
    score_snapshot,
    scoring_code,
    templated_hashes,
)
from graphwatch.rules import (
    RULES,
    THRESHOLD,
    Rule,
    apply_rules,
    category_scores,
    labels_for,
    score,
)
from graphwatch.telegraph import page_text

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "plan" / "fixtures"
KNOWN = {
    line.strip()
    for line in (ROOT / "known.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
}

API_SAMPLE = "Hello,+world!"
SPOOF_TITLE = "www.tenable.com@agfc.harper18.workers.dev/"
# Squatter B's ad, the shape from the shape notes: one invite link three times.
SQUATTER_BODY = (
    "https://t.me/+YztOEovieQIzZjY8 exploits, malware, RATs, steallers and other "
    "stuff https://t.me/+YztOEovieQIzZjY8 https://t.me/+YztOEovieQIzZjY8"
)


def fixture_page(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))["result"]


def page_fields(page: dict) -> tuple[str, str, str]:
    """(title, description, text) as add_snapshot stores them."""
    return page.get("title"), page.get("description"), page_text(page)


def text_of(title: str, description: str, body: str) -> str:
    return page_text({"title": title, "description": description, "content": [body]})


def names(hits) -> list[str]:
    """The resolver rules that fired; the category rules have their own tests."""
    return [h.rule.name for h in hits if h.rule.category == "resolver"]


def all_names(hits) -> list[str]:
    return [h.rule.name for h in hits]


def templated(digest: str) -> dict[str, str]:
    """The computed rules for a page whose body is a template and nothing else."""
    return computed_rules("x" * 100, digest)


def test_fixtures_used_here_are_not_held_out():
    for name in ("Hello-10-17-154", "Hello-10-17-5", "Test-10-16"):
        assert name not in KNOWN


# --------------------------------------------------------------------------
# body_of
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "title, description, text, body",
    [
        ("Hello", "desc", "Hello\ndesc\nline one\nline two", "line one\nline two"),
        ("t", "d", "t\nd\n", ""),
        (None, None, "\n\nbody", "body"),
        (None, None, None, ""),
        # Never guess: a row that was not built by page_text is hashed whole.
        ("Other", "d", "Hello\nd\nbody", "Hello\nd\nbody"),
    ],
)
def test_body_of_is_the_text_after_its_title_and_description_lines(title, description, text, body):
    assert body_of(title, description, text) == body


def test_body_of_matches_what_page_text_built():
    page = fixture_page("Hello-10-17-5")
    title, description, text = page_fields(page)
    assert title + "\n" + description + "\n" + body_of(title, description, text) == text


# --------------------------------------------------------------------------
# body_hash
# --------------------------------------------------------------------------


@pytest.mark.parametrize("body", ["x" * 40, "Привет, это шаблон объявления, длиннее сорока символов"])
def test_body_hash_is_the_sha256_of_a_body_of_forty_characters_or_more(body):
    assert body_hash(body) == hashlib.sha256(body.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("body", ["x" * 39, "я" * 39, API_SAMPLE, ""])
def test_body_hash_is_none_for_a_body_under_forty_characters(body):
    # The API sample is the actor's body. It also sits under other people's
    # API tests, so without the guard the actor would take the templated penalty.
    assert body_hash(body) is None


# --------------------------------------------------------------------------
# templated_hashes
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pairs, templates",
    [
        ([("h1", "Alpha"), ("h1", "Beta"), ("h1", "Gamma"), ("h2", "Alpha")], {"h1"}),
        ([("h1", "Alpha"), ("h1", "Beta")], set()),
        # Ten pages of one body under one title is a busy title, not a squatter.
        ([("h1", "Alpha")] * 10, set()),
        ([(None, "Alpha"), (None, "Beta"), (None, "Gamma")], set()),
    ],
)
def test_a_body_under_three_or_more_titles_is_a_template(pairs, templates):
    # iter(): the pairs come from a database cursor, which is read once
    assert templated_hashes(iter(pairs)) == templates


def test_the_number_of_titles_that_makes_a_template_can_be_changed():
    assert templated_hashes([("h1", "Alpha"), ("h1", "Beta")], min_titles=2) == {"h1"}


# --------------------------------------------------------------------------
# classify_page: known shapes flag, benign shapes do not
# --------------------------------------------------------------------------


def test_classify_page_without_computed_rules_is_apply_rules_and_the_pointer_fixture_flags():
    fields = page_fields(fixture_page("Hello-10-17-154"))
    hits = classify_page(*fields)
    assert hits == apply_rules(*fields)
    assert score(hits) >= THRESHOLD


@pytest.mark.parametrize("name", ["Hello-10-17-5", "Test-10-16"])
def test_benign_fixtures_do_not_flag(name):
    hits = classify_page(*page_fields(fixture_page(name)))
    assert score(hits) < THRESHOLD


def test_a_squatter_page_takes_the_template_penalty_and_the_template_label():
    text = text_of("Cobalt-Strike", "", SQUATTER_BODY)
    digest = body_hash(body_of("Cobalt-Strike", "", text))
    hits = classify_page("Cobalt-Strike", "", text, templated(digest))
    assert names(hits) == ["telegram_link", "templated_body"]
    scores = category_scores(hits)
    assert scores["resolver"] == score(hits) == -3  # as before the categories existed
    assert scores["template_spam"] == 4
    assert labels_for(scores)[0] == "template_spam"


def test_a_templated_spoof_page_still_flags():
    # 5 + 1 - 2: the penalty cannot hide the decisive shape.
    text = text_of(SPOOF_TITLE, API_SAMPLE, API_SAMPLE)
    hits = classify_page(SPOOF_TITLE, API_SAMPLE, text, templated("ab" * 32))
    assert score(hits) >= THRESHOLD


def test_the_actors_api_sample_body_is_a_placeholder_and_still_a_resolver():
    # 13 characters: empty_body holds, and the resolver score does not move.
    text = text_of(SPOOF_TITLE, API_SAMPLE, API_SAMPLE)
    hits = classify_page(SPOOF_TITLE, API_SAMPLE, text, computed_rules(API_SAMPLE))
    assert score(hits) == 6
    assert labels_for(category_scores(hits))[0] == "resolver"
    assert "placeholder" in labels_for(category_scores(hits))


@pytest.mark.parametrize(
    "computed, added",
    [
        ({}, []),
        ({"empty_body": "0 characters"}, ["empty_body"]),
        ({"no_such_rule": "x"}, []),
        # Only rules whose where is "computed" are added by name.
        ({"ip_literal": "8.8.8.8"}, []),
    ],
)
def test_classify_page_adds_only_the_computed_rules_it_is_given_and_the_table_has(computed, added):
    text = text_of("t", "", "x" * 50)
    assert all_names(classify_page("t", "", text, computed)) == added


def test_classify_page_uses_the_table_it_is_given():
    ip_literal = next(r for r in RULES if r.name == "ip_literal")
    only = (Rule("ip_literal", 1, "text", ip_literal.pattern, "x", ip_literal.check),)
    hits = classify_page("t", "", "t\n\n8.8.8.8", templated("ab" * 32), rules=only)
    assert all_names(hits) == ["ip_literal"]


def test_classify_page_tolerates_none_fields():
    # A stored page can have no description, and a row can have no text.
    assert classify_page(None, None, None) == []


def test_computed_hits_carry_their_evidence_and_one_match():
    text = text_of("t", "", "ok")
    hits = classify_page("t", "", text, computed_rules("ok"))
    hit = next(h for h in hits if h.rule.name == "empty_body")
    assert (hit.evidence, hit.matches) == ("2 characters", 1)


def test_computed_hits_are_sorted_into_table_order():
    # templated_body stands before the category rules in the table, so a
    # computed hit added after the pattern hits has to be moved up.
    order = [r.name for r in RULES]
    body = "see t.me/+AbCdEfGh 8.8.8.8:1080 " + "word " * 700
    text = text_of("t", "", body)
    found = all_names(classify_page("t", "", text, computed_rules(body, "ab" * 32)))
    assert {"templated_body", "template_spam", "telegram_invite", "single_ip_port"} <= set(found)
    assert found == sorted(found, key=order.index)


# --------------------------------------------------------------------------
# computed_rules: the facts no regex can see
# (plan/classification-plan-2026-11-15.md)
# --------------------------------------------------------------------------


PAGE_LINK = "/Some-Title-10-12"
CHANNEL = "https://t.me/somenews"
STUB_LINK = "https://track.example.com/?a=12&c=34&o=56"
SHOP_LINK = "https://shop.example.com/?tag=someone-20"
FIVE_PRICES = "\n".join(f"Thing number {n} $1{n}.99" for n in range(5))
SENTENCE = "nothing of interest in this sentence at all. "
# Bytes that are not text, the same on every run
OPAQUE_BYTES = bytes((n * 197 + 13) % 256 for n in range(600))
OPAQUE = base64.b64encode(OPAQUE_BYTES[:72]).decode("ascii")


def sites(count: int, hosts: int) -> list[str]:
    """Different made-up links, spread over a number of sites."""
    return [f"https://site{n % hosts}.example.com/page/{n}" for n in range(count)]


def prose(body: str) -> dict[str, str]:
    return {"long_text_no_link": f"{len(body):,} characters"}


def padded_to_share(urls: list[str], percent: int) -> str:
    """A body of these URLs, one to a line, then as many other characters as
    leave the URLs at that share of it and not one more."""
    shown = "\n".join(urls) + "\n"
    in_urls = sum(len(url) for url in urls)
    return shown + "x" * (in_urls * 100 // percent - len(shown))


LISTING_LINE = "203.0.113.7 port 8080 open"
LONG_LINE = "a line of a listing that runs past thirty characters"
TWENTY_URLS = sites(20, 2)
# Long texts that are one step short of what a guard of long_text_no_link refuses
RUN_UNDER_HALF = "word " * 100 + "A" * 499
RUNS_OF_199 = ("A" * 199 + " ") * 5
RUN_NOT_ASCII = "word " * 100 + "я" * 600
LINES_49 = "\n".join([LISTING_LINE] * 49)
LINES_79_OF_100_SHORT = "\n".join([LISTING_LINE] * 79 + [LONG_LINE] * 21)
LINES_49_AND_BLANK_ONES = "\n".join(["  " + LISTING_LINE] * 49 + ["   "] * 30)
NINE_TAGS = "<b>word</b> " * 4 + "<br> " + "word " * 200
LESS_THAN_SIGNS = "if a < b and b > c then " * 40
# Where a limit is counted on the body as stored and where after stripping it
LONG_WITH_ITS_LINE_END = "word " * 150 + "\n"  # 751 as stored, 749 stripped
RUN_UNDER_HALF_AS_STORED = "A" * 500 + " word" * 99 + " " * 10  # 500 of 1,005, and of 995 stripped
LINES_OF_30 = "\n".join(["x" * 30] * 50)
LINES_30_SHORT_OF_50 = "\n".join([LISTING_LINE] * 30 + [LONG_LINE] * 20 + [""] * 60)
# What stands at the start of page source, one for each of SOURCE_STARTS that
# has no row of its own below
SOURCE_OPENINGS = ("<html>", '<?xml version="1.0"?>', "<head>", "<body>", "<script>", "<blockquote>", "<iframe src=x>")
# A 32-byte key as base64 is 44 characters, the last of them a =
KEY_BASE64 = base64.b64encode(OPAQUE_BYTES[:32])
# Long texts that give passwords, and the ones a label or a secret short of it
HASHED = "SECRET{" + "ab" * 32 + "}"
TWO_PASSWORD_LABELS = "word " * 150 + "\nPassword: one\nпароль - two"
ONE_PASSWORD_LABEL = "word " * 150 + "\nthe guard asked for the password: nobody knew it"
THREE_SECRETS = "word " * 150 + f"\n{HASHED} {HASHED} {HASHED}"
TWO_SECRETS = "word " * 150 + f"\n{HASHED} {HASHED}"
# a hash behind an ordinary word and a colon is not counted, as in some_secrets
THREE_HASHED_WORDS = "word " * 150 + f"\nsize:{HASHED} genre:{HASHED} year:{HASHED}"

# For the rules of the second round (6 December)
OUT = "https://news.example.com/a"
OTHER_OUT = "https://news.example.com/b"
SITE_LINKS = [f"/news/{n}" for n in range(5)]
FOOTER_LINE = "Generated by RSStT. The copyright belongs to the original author."
CARD = "A card of the feed, a line or two of it. Source\n" + FOOTER_LINE
# Two of the six phrases a download site prints under a file, and all six
TWO_FILE_PHRASES = "Информация о файле\nСкачано раз: 120\n"
SIX_FILE_PHRASES = "Файл проверен. Место в рейтинге: 7. Ссылка на загрузку. Скачано раз: 120. Информация о файле. Загрузить здесь"
# Made-up recovery phrases: words of the list, picked by their number. The
# step is over half the list, so the numbers go up and down as a real
# phrase's do. No real phrase is written anywhere in the tests
LIST_WORDS = [ENGLISH[(n * 1223 + 5) % 2048] for n in range(24)]
TWELVE_WORDS = " ".join(LIST_WORDS[:12])
TEN_DIFFERENT_OF_TWELVE = " ".join(LIST_WORDS[:10] + LIST_WORDS[:2])
RUNS_OF_12_AND_15 = " ".join(LIST_WORDS[:12]) + " 2) " + " ".join(LIST_WORDS[:15])
RUNS_OF_15_AND_12 = " ".join(LIST_WORDS[:15]) + " 2) " + " ".join(LIST_WORDS[:12])


def list_run(words: int, swaps: int) -> str:
    """The first words of the list in its own order, but for a number of
    neighbours that have changed places: each such pair is one step down the
    list, so words - 1 - swaps of the words - 1 steps go up."""
    run = list(ENGLISH[:words])
    for at in range(2, 2 + 3 * swaps, 3):
        run[at], run[at + 1] = run[at + 1], run[at]
    return " ".join(run)


def few_links(body: str, links: int = 1) -> dict[str, str]:
    counted = "1 link" if links == 1 else f"{links} links"
    return {"long_text_few_links": f"{len(body):,} characters, {counted}"}


def as_text(body: str) -> dict[str, str]:
    """The text argument for a page with this body: a title line, an empty
    description line and the body, as page_text joins them."""
    return {"text": "Title\n\n" + body}


# body, templated, hrefs, how many of them sit in a list item, and what holds.
# Each shape that holds stands beside the nearest one that does not.
COMPUTED_SHAPES = [
    ("an ordinary body of ordinary length", None, (), 0, {}),
    # --- empty_body: under 20 characters, counted after stripping ---
    ("", None, (), 0, {"empty_body": "0 characters"}),
    ("   \n", None, (), 0, {"empty_body": "0 characters"}),
    ("x" * 19, None, (), 0, {"empty_body": "19 characters"}),
    ("  " + "x" * 19 + "\n", None, (), 0, {"empty_body": "19 characters"}),
    ("x" * 20, None, (), 0, {}),
    # --- long_text_no_link: over 750 characters (3,000 until 6 December) ---
    ("word " * 150 + "s", None, (), 0, {"long_text_no_link": "751 characters"}),
    ("word " * 150, None, (), 0, {}),
    # the 750 are of the body as stored, the line end at its foot included
    (LONG_WITH_ITS_LINE_END, None, (), 0, prose(LONG_WITH_ITS_LINE_END)),
    # a link behind the words, wherever it leads out: one link out makes the
    # text an article (the second round), and a link to Telegram makes it neither
    ("word " * 300, None, ["https://files.example.com/setup.exe"], 0, few_links("word " * 300)),
    ("word " * 300, None, ["t.me/somenews"], 0, {}),
    # but a link to another Telegraph page is the next chapter, and one into
    # a site the page was copied from leads nowhere here
    ("word " * 300, None, [PAGE_LINK], 0, prose("word " * 300)),
    # two are still chapters; three are a page of links with text around them
    ("word " * 300, None, [PAGE_LINK, "/Some-Title-10-12-2"], 0, prose("word " * 300)),
    ("word " * 300, None, [PAGE_LINK, "/Some-Title-10-12-2", "/Other-Title-10-13"], 0, {}),
    ("word " * 300, None, ["/news/7", "#top"], 0, prose("word " * 300)),
    # guard: half of the body or more in unbroken ASCII runs of 200 and up
    ("word " * 100 + "A" * 500, None, (), 0, {}),
    (RUN_UNDER_HALF, None, (), 0, prose(RUN_UNDER_HALF)),
    (RUNS_OF_199, None, (), 0, prose(RUNS_OF_199)),  # 199 is a long word, not a run
    (RUN_NOT_ASCII, None, (), 0, prose(RUN_NOT_ASCII)),  # and a run is ASCII
    ("word " * 100 + ("A" * 200 + " ") * 3, None, (), 0, {}),  # 200 is a run
    # the half is of the body as stored too
    (RUN_UNDER_HALF_AS_STORED, None, (), 0, prose(RUN_UNDER_HALF_AS_STORED)),
    # guard: a listing is 50 lines or more, four in five under 30 characters
    ("\n".join([LISTING_LINE] * 50), None, (), 0, {}),
    (LINES_49, None, (), 0, prose(LINES_49)),
    ("\n".join(["x" * 29] * 50), None, (), 0, {}),
    (LINES_OF_30, None, (), 0, prose(LINES_OF_30)),  # 30 characters is not a short line
    ("\n".join([LISTING_LINE] * 40 + [LONG_LINE] * 10), None, (), 0, {}),
    (LINES_79_OF_100_SHORT, None, (), 0, prose(LINES_79_OF_100_SHORT)),
    # a line is measured after stripping it, and an empty one is no line
    ("\n\n".join([LISTING_LINE + " " * 10] * 50), None, (), 0, {}),
    (LINES_49_AND_BLANK_ONES, None, (), 0, prose(LINES_49_AND_BLANK_ONES)),
    # nor is an empty line a short one: 30 short lines of 50, and 60 empty
    (LINES_30_SHORT_OF_50, None, (), 0, prose(LINES_30_SHORT_OF_50)),
    # guard: page source, by how it starts or by ten tags
    ("<!DOCTYPE html>\n" + "word " * 200, None, (), 0, {}),
    ("\n  <Div class=x>" + "word " * 200, None, (), 0, {}),
    *((opening + "\n" + "word " * 200, None, (), 0, {}) for opening in SOURCE_OPENINGS),
    ("<b>word</b> " * 5 + "word " * 200, None, (), 0, {}),
    ("word " * 250 + "<b>word</b> " * 5, None, (), 0, {}),  # the tags are looked for past the start
    (NINE_TAGS, None, (), 0, prose(NINE_TAGS)),
    (LESS_THAN_SIGNS, None, (), 0, prose(LESS_THAN_SIGNS)),
    # guard: a sheet of accounts gives passwords: two labels, or three hashed secrets
    (TWO_PASSWORD_LABELS, None, (), 0, {}),
    (ONE_PASSWORD_LABEL, None, (), 0, prose(ONE_PASSWORD_LABEL)),
    (THREE_SECRETS, None, (), 0, {}),
    (TWO_SECRETS, None, (), 0, prose(TWO_SECRETS)),
    (THREE_HASHED_WORDS, None, (), 0, prose(THREE_HASHED_WORDS)),
    # --- telegraph_link_chain: ten links to pages, and half of all links ---
    ("x" * 50, None, [PAGE_LINK] * 10, 0, {"telegraph_link_chain": "10 of 10 links"}),
    ("x" * 50, None, [PAGE_LINK] * 10 + sites(10, 3), 0, {"telegraph_link_chain": "10 of 20 links"}),
    ("x" * 50, None, [PAGE_LINK] * 10 + sites(11, 3), 0, {}),
    # a chain is of relative links: the same page named in full ten times is not one
    ("x" * 50, None, ["https://telegra.ph/Some-Title-10-12"] * 10, 0, {}),
    # --- telegraph_hop: up to nine links, all to pages, under 200 characters ---
    ("x" * 50, None, [PAGE_LINK] * 9, 0, {"telegraph_hop": "9 links"}),
    ("x" * 200, None, [PAGE_LINK], 0, {"telegraph_hop": "1 link"}),
    ("\n" + "x" * 200 + "\n", None, [PAGE_LINK], 0, {"telegraph_hop": "1 link"}),  # counted after stripping
    ("x" * 201, None, [PAGE_LINK], 0, {}),
    ("x" * 50, None, [PAGE_LINK, "https://telegra.ph/Other-Title-11-01-2"], 0, {"telegraph_hop": "2 links"}),
    ("x" * 50, None, [PAGE_LINK, "https://example.com/"], 0, {}),
    ("x" * 50, None, ["/Some-Title"], 0, {}),
    # or the body is one address of a page and nothing else, link or no link
    ("https://telegra.ph/Some-Title-10-12\n", None, (), 0, {"telegraph_hop": "the body is one address"}),
    ("https://telegra.ph/Some-Title-10-12 today", None, (), 0, {}),
    # The body's way in holds beside a link that is no page link. On the
    # backup that link is the body's own address, with no title in its path
    ("https://telegra.ph/-10-12-3", None, ["https://telegra.ph/-10-12-3"], 0, {"telegraph_hop": "the body is one address"}),
    # --- telegram_only_links: a link, every link to Telegram, 1,000 characters ---
    ("x" * 1000, None, [CHANNEL], 0, {"telegram_only_links": "1 link"}),
    ("  " + "x" * 1000 + "\n", None, [CHANNEL], 0, {"telegram_only_links": "1 link"}),  # counted after stripping
    ("x" * 1001, None, [CHANNEL], 0, {}),
    ("x" * 50, None, [CHANNEL, "tg://resolve?domain=somenews", "t.me/other"], 0, {"telegram_only_links": "3 links"}),
    ("x" * 50, None, [CHANNEL, "https://example.com/"], 0, {}),
    ("x" * 50, None, [CHANNEL, PAGE_LINK], 0, {}),
    ("x" * 50 + " https://t.me/somenews", None, (), 0, {}),
    # --- link_farm: 40 different links out, 10 sites, under half in list items ---
    ("x" * 50, None, sites(40, 10), 0, {"link_farm": "40 links to 10 sites"}),
    ("x" * 50, None, sites(39, 10), 0, {}),
    ("x" * 50, None, sites(40, 9), 0, {}),
    ("x" * 50, None, sites(20, 10) * 2, 0, {}),  # the same 20, twice
    ("x" * 50, None, [url.partition("://")[2] for url in sites(40, 10)], 0, {}),  # no scheme, so no site
    ("x" * 50, None, sites(40, 10), 19, {"link_farm": "40 links to 10 sites"}),
    ("x" * 50, None, sites(40, 10), 20, {}),
    # half of all the links, the repeats counted: 20 of these 80 are listed
    ("x" * 50, None, sites(40, 10) * 2, 20, {"link_farm": "40 links to 10 sites"}),
    ("x" * 50, None, sites(39, 9) + ["https:///nowhere"], 0, {}),  # a link with no site adds none
    # --- link_list_body: 20 different links out, and the body is 70% addresses ---
    ("\n".join(TWENTY_URLS), None, TWENTY_URLS, 0, {"link_list_body": "20 links"}),
    ("\n".join(TWENTY_URLS[:19]), None, TWENTY_URLS[:19], 0, {}),
    ("\n".join(TWENTY_URLS), None, TWENTY_URLS[:19], 0, {}),  # typed, and one never made a link
    ("book " * 200, None, TWENTY_URLS, 0, {}),
    (padded_to_share(TWENTY_URLS, 70), None, TWENTY_URLS, 0, {"link_list_body": "20 links"}),
    (padded_to_share(TWENTY_URLS, 70) + "x", None, TWENTY_URLS, 0, {}),
    (padded_to_share(TWENTY_URLS, 70) + "\n\n\n", None, TWENTY_URLS, 0, {"link_list_body": "20 links"}),  # of the stripped body
    # 20 linked pictures and no text: no address is in the body, so it is not a body of links
    ("", None, TWENTY_URLS, 0, {"empty_body": "0 characters"}),
    ("\n".join(TWENTY_URLS), None, TWENTY_URLS, 9, {"link_list_body": "20 links"}),
    ("\n".join(TWENTY_URLS), None, TWENTY_URLS, 10, {}),
    # --- affiliate_stub: under 20 characters over one link out with three numbers in its query ---
    ("open me", None, [STUB_LINK], 0, {"empty_body": "7 characters", "affiliate_stub": "3 numeric values"}),
    ("x" * 20, None, [STUB_LINK], 0, {}),
    ("open me", None, [STUB_LINK, STUB_LINK], 0, {"empty_body": "7 characters"}),
    ("open me", None, ["https://track.example.com/?a=12&c=34&o=x56"], 0, {"empty_body": "7 characters"}),
    ("open me", None, ["https://track.example.com/12/34/56?a=12&c=34"], 0, {"empty_body": "7 characters"}),
    # digits of another script are digits to str.isdigit and not to a tracker
    ("open me", None, ["https://track.example.com/?a=١٢&c=٣٤&o=٥٦"], 0, {"empty_body": "7 characters"}),
    ("open me", None, ["//track.example.com/?a=12&c=34&o=56"], 0, {"empty_body": "7 characters"}),
    # an address urlsplit refuses
    ("open me", None, ["https://[track/?a=12&c=34&o=56"], 0, {"empty_body": "7 characters"}),
    ("open me", None, [STUB_LINK + "&p=" + "x" * (2000 - len(STUB_LINK) - 3)], 0, {"empty_body": "7 characters", "affiliate_stub": "3 numeric values"}),
    ("open me", None, [STUB_LINK + "&p=" + "x" * (2001 - len(STUB_LINK) - 3)], 0, {"empty_body": "7 characters"}),
    # a link that stays on Telegraph, under any of its names, is no redirect;
    # a site whose name only ends in the same letters is another site
    ("open me", None, ["https://www.telegra.ph/x?a=12&c=34&o=56"], 0, {"empty_body": "7 characters"}),
    ("open me", None, ["https://example-telegra.ph/?a=12&c=34&o=56"], 0, {"empty_body": "7 characters", "affiliate_stub": "3 numeric values"}),
    # --- price_list_repeated_link: five prices over one link out, five times ---
    (FIVE_PRICES, None, [SHOP_LINK] * 5, 0, {"price_list_repeated_link": "5 prices, one link 5 times"}),
    (FIVE_PRICES + " $ 7,50", None, [STUB_LINK, *[SHOP_LINK] * 6, STUB_LINK], 3, {"price_list_repeated_link": "6 prices, one link 6 times"}),
    # the same price five times is five prices
    ("Thing $9.99\n" * 5, None, [SHOP_LINK] * 5, 0, {"price_list_repeated_link": "5 prices, one link 5 times"}),
    (FIVE_PRICES, None, [SHOP_LINK] * 4, 0, {}),
    (FIVE_PRICES, None, [SHOP_LINK] * 4 + [STUB_LINK] * 4, 0, {}),  # eight links, and none of them five times
    (FIVE_PRICES.replace("$14.99", "14.99"), None, [SHOP_LINK] * 5, 0, {}),
    (FIVE_PRICES.replace("$", "€"), None, [SHOP_LINK] * 5, 0, {}),
    (FIVE_PRICES, None, (), 0, {}),
    # a link that stays on Telegraph, or carries no scheme, is not a link out
    # (five paths of a site are copied_site_links since the second round)
    (FIVE_PRICES, None, ["/news/7"] * 5, 0, {"copied_site_links": "5 links"}),
    (FIVE_PRICES, None, [SHOP_LINK.partition("://")[2]] * 5, 0, {}),
    # --- opaque_body: one encoded run of bytes that are not text ---
    (OPAQUE, None, (), 0, {"opaque_body": "96 characters of base64"}),
    ("\n " + OPAQUE + " \n", None, (), 0, {"opaque_body": "96 characters of base64"}),
    (OPAQUE[:64], None, (), 0, {"opaque_body": "64 characters of base64"}),
    (OPAQUE[:63], None, (), 0, {}),
    (OPAQUE_BYTES[:72].hex(), None, (), 0, {"opaque_body": "144 characters of hex"}),
    (base64.b85encode(OPAQUE_BYTES[:72]).decode("ascii"), None, (), 0, {"opaque_body": "90 characters of base85"}),
    # the run is long, and it is not prose
    (base64.b64encode(OPAQUE_BYTES).decode("ascii"), None, (), 0, {"opaque_body": "800 characters of base64"}),
    # 800 characters of an encoded sentence are a long word: text, and no link
    (base64.b64encode((SENTENCE * 14)[:600].encode("ascii")).decode("ascii"), None, (), 0, {}),
    # wrapped: every piece but the last is 60 or more, the line break is not
    # counted, and the pieces together are 64 or more
    (OPAQUE[:60] + "\n" + OPAQUE[60:], None, (), 0, {"opaque_body": "96 characters of base64"}),
    (OPAQUE[:59] + "\n" + OPAQUE[59:], None, (), 0, {}),
    (OPAQUE[:60] + "\n" + OPAQUE[60:63], None, (), 0, {}),  # 64 characters with the line break, 63 without
    # 24 different characters, or 12 of hex
    ("ABCDEFGHIJKLMabcdefghi01" * 3, None, (), 0, {"opaque_body": "72 characters of base64"}),
    ("ABCDEFGHIJKLMabcdefgh01" * 4, None, (), 0, {}),
    # and base64 of bytes has a digit, a capital and a small letter: letters
    # typed with a flat hand and a long camel-case name have not
    ("ABCDEFGHIJKLMNOPQRSTUVWX" * 3, None, (), 0, {}),
    ("ABCDEFGHIJKLMabcdefghijk" * 3, None, (), 0, {}),
    ("abcdefghijklmnopqrstuv01" * 3, None, (), 0, {}),
    ("ABCDEFGHIJKLMNOPQRSTUV01" * 3, None, (), 0, {}),
    ("getTheUserAccountSettingsFromTheRemoteConfigurationServiceProviderFactoryBean", None, (), 0, {}),
    # the same is asked of the inner run of a token encoded twice
    (("ABCDEFGHIJKLMNOPQRSTUVWX" * 2).encode("ascii").hex(), None, (), 0, {}),
    ("0123456789ab" * 6, None, (), 0, {"opaque_body": "72 characters of hex"}),
    ("0123456789a" * 6, None, (), 0, {}),
    ("0123456789abAB" * 6, None, (), 0, {}),  # not hex, and 14 characters are too few for base64
    # encoded twice: the inner run is base64 of 44 characters or more, of bytes that are not text
    (KEY_BASE64.hex(), None, (), 0, {"opaque_body": "88 characters of hex"}),
    (KEY_BASE64.rstrip(b"=").hex(), None, (), 0, {}),  # 43 characters
    # an inner run of hex has 16 different characters at most, and 24 are asked of it
    (base64.b64encode(OPAQUE_BYTES[:36].hex().encode("ascii")).decode("ascii"), None, (), 0, {}),
    # a sentence encoded twice is text in the end
    (base64.b64encode(base64.b64encode((SENTENCE * 3).encode("ascii"))).decode("ascii"), None, (), 0, {}),
    # --- long_text_few_links: over 800 characters, a link out, 750 characters to each link ---
    ("word " * 160 + "s", None, [OUT], 0, few_links("word " * 160 + "s")),
    ("word " * 160, None, [OUT], 0, {}),
    ("word " * 160 + "\n", None, [OUT], 0, few_links("word " * 160 + "\n")),  # of the body as stored
    ("word " * 300, None, [OUT, OTHER_OUT], 0, few_links("word " * 300, 2)),
    ("word " * 299 + "word", None, [OUT, OTHER_OUT], 0, {}),  # 1,499 characters for two links
    ("word " * 200, None, [OUT, OUT, OUT], 0, few_links("word " * 200)),  # one link three times is one link
    # a link typed into the body is a link, and the same one behind it is not a second
    ("word " * 200 + OUT, None, (), 0, few_links("word " * 200 + OUT)),
    ("word " * 200 + OUT, None, [OUT], 0, few_links("word " * 200 + OUT)),
    ("word " * 200 + OUT, None, [OTHER_OUT], 0, {}),
    ("word " * 300 + OUT, None, [OTHER_OUT], 0, few_links("word " * 300 + OUT, 2)),
    # a link that stays on Telegraph is not counted, and no link at all is prose
    ("word " * 200, None, [OUT, "/news/7", "#top"], 0, few_links("word " * 200)),
    ("word " * 200, None, ["/news/7", "#top"], 0, prose("word " * 200)),
    # a link to Telegram, behind the words or typed, makes it an advert's shape
    ("word " * 300, None, [OUT, CHANNEL], 0, {}),
    ("word " * 300, None, [OUT, "t.me/somenews"], 0, {}),
    ("word " * 200 + " t.me/somenews", None, [OUT], 0, {}),
    # the host decides where a link goes, not how it is spelled: Telegram's
    # other hosts, capitals, the app's own scheme, and an address typed out
    ("word " * 300, None, [OUT, "https://telegram.me/somenews"], 0, {}),
    ("word " * 300, None, [OUT, "https://T.ME/somenews"], 0, {}),
    ("word " * 300, None, [OUT, "tg://resolve?domain=somenews"], 0, {}),
    ("word " * 300 + "https://telegram.dog/somenews", None, (), 0, {}),
    ("word " * 300, None, [OUT, "https://telegram.example.com/blog"], 0, few_links("word " * 300, 2)),  # the word in a host is not Telegram's host
    # t.me/ anywhere in a link still turns the page away, as the audit's step 10 has it
    ("word " * 300, None, [OUT, "https://news.example.com/t.me/somenews"], 0, {}),
    # a full stop or a bracket behind a typed address is the sentence's: the
    # address and the link behind it are still one link
    ("word " * 200 + OUT + ".", None, [OUT], 0, few_links("word " * 200 + OUT + ".")),
    ("word " * 200 + "(" + OUT + ")", None, [OUT + ")"], 0, few_links("word " * 200 + "(" + OUT + ")")),
    ("word " * 200 + OUT + ". " + OUT + ",", None, (), 0, few_links("word " * 200 + OUT + ". " + OUT + ",")),
    # the guards of long_text_no_link, each from its nearest side
    ("word " * 200, None, [OUT, PAGE_LINK, "/Some-Title-10-12-2"], 0, few_links("word " * 200)),
    ("word " * 200, None, [OUT, PAGE_LINK, "/Some-Title-10-12-2", "/Other-Title-10-13"], 0, {}),
    # and the same pages written with the host: two are links out like any
    # other, three make a page of links
    ("word " * 500, None, ["https://telegra.ph/Some-Title-10-12-1", "http://www.telegra.ph/Some-Title-10-12-2/"], 0, few_links("word " * 500, 2)),
    ("word " * 500, None, ["https://telegra.ph/Some-Title-10-12-1", "http://www.telegra.ph/Some-Title-10-12-2/", "https://telegra.ph/Other-Title-10-13"], 0, {}),
    ("word " * 500, None, [OUT, PAGE_LINK, "/Some-Title-10-12-2", "https://telegra.ph/Other-Title-10-13"], 0, {}),
    ("word " * 100 + "A" * 500, None, [OUT], 0, {}),
    (RUN_UNDER_HALF, None, [OUT], 0, few_links(RUN_UNDER_HALF)),
    ("\n".join([LISTING_LINE] * 50), None, [OUT], 0, {}),
    (LINES_49, None, [OUT], 0, few_links(LINES_49)),
    ("<!DOCTYPE html>\n" + "word " * 200, None, [OUT], 0, {}),
    (NINE_TAGS, None, [OUT], 0, few_links(NINE_TAGS)),
    ("word " * 20 + TWO_PASSWORD_LABELS, None, [OUT], 0, {}),
    ("word " * 20 + ONE_PASSWORD_LABEL, None, [OUT], 0, few_links("word " * 20 + ONE_PASSWORD_LABEL)),
    (THREE_SECRETS, None, [OUT], 0, {}),
    (TWO_SECRETS, None, [OUT], 0, few_links(TWO_SECRETS)),
    # --- copied_site_links: five links into the site a page was copied from ---
    ("x" * 50, None, SITE_LINKS, 0, {"copied_site_links": "5 links"}),
    ("x" * 50, None, SITE_LINKS[:4], 0, {}),
    ("x" * 50, None, ["/tags/politics"] * 5, 0, {"copied_site_links": "5 links"}),  # every one is counted
    # a picture on Telegraph, a host with no scheme, another page, a place on
    # this page and a path that does not start at the root are none of them
    ("x" * 50, None, [*SITE_LINKS[:4], "/file/abc.jpg", "//news.example.com/5", PAGE_LINK, "#top", "news/5"], 0, {}),
    # neither is a heading on another page, or that page with a query or a / behind it
    ("x" * 50, None, [*SITE_LINKS[:4], PAGE_LINK + "#part-1", PAGE_LINK + "?x=1", PAGE_LINK + "/"], 0, {}),
    ("x" * 50, None, [*SITE_LINKS[:4], "/news/5#comments"], 0, {"copied_site_links": "5 links"}),
    # a long page's five links to its own headings leave it prose
    ("word " * 300, None, [f"{PAGE_LINK}#part-{n}" for n in range(5)], 0, prose("word " * 300)),
    # and long_text_no_link does not hold beside it: dead site links make an article
    ("word " * 300, None, SITE_LINKS, 0, {"copied_site_links": "5 links"}),
    ("word " * 300, None, SITE_LINKS[:4], 0, prose("word " * 300)),
    ("word " * 300, None, [OUT, *SITE_LINKS], 0, {"copied_site_links": "5 links", **few_links("word " * 300)}),
    # --- recovery_phrase: twelve words of the wallet list in a row, ten of them different ---
    (TWELVE_WORDS, None, (), 0, {"recovery_phrase": "12 words"}),
    (" ".join(LIST_WORDS[:11]), None, (), 0, {}),
    ("my notes\n" + "\n".join(LIST_WORDS) + "\n2026", None, (), 0, {"recovery_phrase": "24 words"}),
    (TEN_DIFFERENT_OF_TWELVE, None, (), 0, {"recovery_phrase": "12 words"}),
    (" ".join(LIST_WORDS[:9] + LIST_WORDS[:3]), None, (), 0, {}),
    (" ".join(LIST_WORDS[:6] + ["2)"] + LIST_WORDS[6:12]), None, (), 0, {}),  # another word ends a run
    (" ".join(LIST_WORDS[:12]).title(), None, (), 0, {}),  # the list is in small letters, and so is a wallet's phrase
    # the longest run is the evidence, wherever it stands
    (RUNS_OF_12_AND_15, None, (), 0, {"recovery_phrase": "15 words"}),
    (RUNS_OF_15_AND_12, None, (), 0, {"recovery_phrase": "15 words"}),
    # the published list in its own order is nobody's phrase: nine steps in
    # ten going up the list, from each side of that line
    (" ".join(ENGLISH[:12]), None, (), 0, {}),
    ("\n".join(ENGLISH[100:130]), None, (), 0, {}),
    (" ".join(ENGLISH), None, (), 0, prose(" ".join(ENGLISH))),  # all 2,048 are words, and not a phrase
    (list_run(21, 2), None, (), 0, {}),  # 18 of 20 steps
    (list_run(21, 3), None, (), 0, {"recovery_phrase": "21 words"}),  # 17 of 20
    (list_run(101, 10), None, (), 0, {}),  # 90 of 100
    (list_run(101, 11), None, (), 0, {"recovery_phrase": "101 words"}),  # 89 of 100
    # the same word twice is not a step up: 17 of 20, with one pair that
    # changed places and two words said twice
    (list_run(19, 1) + f" {ENGLISH[18]} {ENGLISH[18]}", None, (), 0, {"recovery_phrase": "21 words"}),
    # a phrase on a page that also posts the list is still found
    (" ".join(ENGLISH[:40]) + "\nmine: " + TWELVE_WORDS, None, (), 0, {"recovery_phrase": "12 words"}),
]

# The same, for the rules that read more than the body and the hrefs: what
# they are handed besides is the last of the row, as computed_rules names it
MORE_SHAPES = [
    # --- feed_footer: the bot's line in the text, and five different links out at most ---
    (CARD, None, [OUT, OTHER_OUT], 0, {"feed_footer": "2 links"}, as_text(CARD)),
    (CARD.upper(), None, [OUT], 0, {"feed_footer": "1 link"}, as_text(CARD.upper())),
    # folded as a gate is: a long s is an s
    (CARD.replace("RSStT", "R\u017fStT"), None, [OUT], 0, {"feed_footer": "1 link"}, as_text(CARD.replace("RSStT", "R\u017fStT"))),
    (CARD, None, (), 0, {"feed_footer": "0 links"}, as_text(CARD)),
    (CARD, None, sites(5, 5), 0, {"feed_footer": "5 links"}, as_text(CARD)),
    (CARD, None, sites(6, 6), 0, {}, as_text(CARD)),
    (CARD, None, sites(5, 5) * 2, 0, {"feed_footer": "5 links"}, as_text(CARD)),  # different ones
    (CARD, None, [OUT, "/news/7", "t.me/somenews"], 0, {"feed_footer": "1 link"}, as_text(CARD)),  # only a scheme leads out
    (CARD.replace("RSStT", "a feed reader"), None, [OUT], 0, {}, as_text(CARD.replace("RSStT", "a feed reader"))),
    (CARD, None, [OUT], 0, {}, {}),  # the text is where the line is looked for
    # --- download_block: two of the six phrases under a file ---
    (TWO_FILE_PHRASES, None, (), 0, {"download_block": "2 of 6 phrases"}, as_text(TWO_FILE_PHRASES)),
    (TWO_FILE_PHRASES.upper(), None, (), 0, {"download_block": "2 of 6 phrases"}, as_text(TWO_FILE_PHRASES.upper())),
    (SIX_FILE_PHRASES, None, (), 0, {"download_block": "6 of 6 phrases"}, as_text(SIX_FILE_PHRASES)),
    # the text is the title as well: one phrase there and one in the body are two
    ("Скачано раз: 120, смотрите ниже", None, (), 0, {"download_block": "2 of 6 phrases"}, {"text": "Информация о файле\n\nСкачано раз: 120, смотрите ниже"}),
    ("Скачано раз: 120\n" * 6, None, (), 0, {}, as_text("Скачано раз: 120\n" * 6)),  # one phrase six times is one phrase
    ("Информация о файлах, скачано много раз", None, (), 0, {}, as_text("Информация о файлах, скачано много раз")),
    # --- handle_over_outside_link: a Telegram name for the words, another site behind them ---
    ("x" * 50, None, [OUT], 0, {"handle_over_outside_link": "1 link"}, {"shown": ["@some_shop_bot"]}),
    ("x" * 50, None, [OUT], 0, {"handle_over_outside_link": "1 link"}, {"shown": ["t.me/some_shop_bot"]}),
    ("x" * 50, None, [OUT], 0, {}, {"shown": ["our bot"]}),
    ("x" * 50, None, [OUT], 0, {}, {"shown": ["write to @some_shop_bot"]}),
    ("x" * 50, None, [OUT], 0, {}, {}),  # no words were handed over
    ("x" * 50, None, [OUT, OTHER_OUT, OUT], 0, {"handle_over_outside_link": "2 links"}, {"shown": ["@some_shop_bot", "here", "@some_shop_bot"]}),
    # the reader ends up where the words say: the address holds the name it
    # shows, in whatever letters, or carries an address on Telegram
    ("x" * 50, None, ["https://viewer.example.com/s/Some_Channel/12"], 0, {}, {"shown": ["@some_channel"]}),
    ("x" * 50, None, ["https://viewer.example.com/s/some_channel/12"], 0, {}, {"shown": ["https://T.me/Some_Channel?single"]}),
    ("x" * 50, None, ["https://viewer.example.com/s/some_channe/12"], 0, {"handle_over_outside_link": "1 link"}, {"shown": ["@some_channel"]}),  # a letter short of the name
    ("x" * 50, None, ["https://go.example.com/away?to=https://T.me/+AbCdEfGh"], 0, {}, {"shown": ["@some_channel"]}),
    ("x" * 50, None, ["https://go.example.com/away?to=telegram.me/joinchat/AbCdEfGh"], 0, {}, {"shown": ["@some_channel"]}),
    ("x" * 50, None, ["https://go.example.com/away?to=telegram.dog/joinchat/AbCdEfGh"], 0, {}, {"shown": ["@some_channel"]}),
    # a host that only starts like Telegram's is not an address on Telegram
    ("x" * 50, None, ["https://go.example.com/away?to=t.me.example.com/a"], 0, {"handle_over_outside_link": "1 link"}, {"shown": ["@some_channel"]}),
    # one link of the two is counted
    ("x" * 50, None, [OUT, "https://viewer.example.com/s/some_channel/12"], 0, {"handle_over_outside_link": "1 link"}, {"shown": ["@some_channel", "@some_channel"]}),
    # the address is on Telegram, as the words say, or has no scheme and leads nowhere
    ("x" * 50, None, [CHANNEL], 0, {"telegram_only_links": "1 link"}, {"shown": ["@somenews"]}),
    ("x" * 50, None, ["tg://resolve?domain=other_name"], 0, {"telegram_only_links": "1 link"}, {"shown": ["@some_shop_bot"]}),  # the app's own scheme, under another name
    ("x" * 50, None, ["news.example.com/a"], 0, {}, {"shown": ["@some_shop_bot"]}),
    ("x" * 50, None, ["/news/7"], 0, {}, {"shown": ["@some_shop_bot"]}),
]


def test_the_computed_rules_in_the_table_are_the_ones_computed_rules_returns():
    in_table = {r.name for r in RULES if r.where == "computed"}
    returned = set(computed_rules("x" * 100, "ab" * 32))
    for body, templated, hrefs, in_list, _held in COMPUTED_SHAPES:
        returned |= set(computed_rules(body, templated, hrefs, in_list))
    for body, templated, hrefs, in_list, _held, more in MORE_SHAPES:
        returned |= set(computed_rules(body, templated, hrefs, in_list, **more))
    assert returned == in_table == {
        "templated_body",
        "template_spam",
        "opaque_body",
        "telegram_only_links",
        "telegraph_link_chain",
        "telegraph_hop",
        "link_farm",
        "link_list_body",
        "affiliate_stub",
        "price_list_repeated_link",
        "empty_body",
        "long_text_no_link",
        "long_text_few_links",
        "feed_footer",
        "copied_site_links",
        "download_block",
        "handle_over_outside_link",
        "recovery_phrase",
    }


@pytest.mark.parametrize("body, templated, hrefs, in_list, held, more", [(*shape, {}) for shape in COMPUTED_SHAPES] + MORE_SHAPES)
def test_computed_rules_hold_for_a_shape_and_not_for_the_nearest_one(body, templated, hrefs, in_list, held, more):
    assert computed_rules(body, templated, hrefs, in_list, **more) == held


def test_a_templated_body_holds_both_template_rules_with_the_same_evidence():
    held = computed_rules("x" * 100, "abcdef0123456789" * 4)
    assert held == {
        "templated_body": "body abcdef012345",
        "template_spam": "body abcdef012345",
    }


@pytest.mark.parametrize("link", ["https://example.com", "t.me/somenews", "vless://x@y"])
def test_a_long_body_with_a_link_is_not_long_text_no_link(link):
    # Since the second round the first of them is an article; the other two
    # are still nothing
    held = computed_rules("word " * 601 + link)
    assert held == (few_links("word " * 601 + link) if link.startswith("https://") else {})


def test_a_long_text_with_a_link_behind_its_words_is_not_prose():
    body = "word " * 700
    assert computed_rules(body, None, ["https://files.example.com/setup.exe"]) == few_links(body)


def test_a_templated_long_body_holds_all_three():
    held = computed_rules("word " * 601, "ab" * 32)
    assert set(held) == {"templated_body", "template_spam", "long_text_no_link"}


# --------------------------------------------------------------------------
# link_targets: the addresses behind a page's links (decided 22 November)
# --------------------------------------------------------------------------


def content_of(*nodes) -> str:
    return json.dumps(list(nodes))


def anchor(href: str, text: str = "Download here") -> dict:
    return {"tag": "a", "attrs": {"href": href}, "children": [text]}


def test_link_targets_gives_the_href_the_text_does_not_show():
    content = content_of({"tag": "p", "children": ["Free game. ", anchor("https://files.example.com/setup.exe")]})
    assert link_targets(content, "t\n\nFree game. Download here\n") == ["https://files.example.com/setup.exe"]


@pytest.mark.parametrize("url", ["https://example.com/page", "https://example.com/wiki/Mercury_(planet)"])
def test_a_url_that_is_its_own_link_text_is_not_given_twice(url):
    # Telegraph turns a URL typed into the body into a link to itself.
    content = content_of({"tag": "p", "children": [anchor(url, url)]})
    assert link_targets(content, f"t\n\n{url}\n") == []


def test_a_visible_url_followed_by_punctuation_is_not_given_a_second_time():
    url = "https://example.com/page"
    content = content_of({"tag": "p", "children": ["see ", anchor(url, url), ", then go on"]})
    assert link_targets(content, f"t\n\nsee {url}, then go on\n") == []


def test_a_hidden_target_that_is_the_start_of_a_longer_visible_url_is_still_given():
    # "Is the target somewhere in the text" hid https://site/a behind a
    # visible https://site/abc.
    content = content_of({"tag": "p", "children": ["see https://files.example.com/setup.exe.html ", anchor("https://files.example.com/setup.exe")]})
    text = "t\n\nsee https://files.example.com/setup.exe.html Download here\n"
    assert link_targets(content, text) == ["https://files.example.com/setup.exe"]


def test_a_picture_or_video_on_the_page_is_not_a_link_target():
    content = content_of({"tag": "img", "attrs": {"src": "/file/abc123.jpg"}}, {"tag": "p", "children": [anchor("#top", "up")]})
    assert link_targets(content, "t\n\nup\n") == []


def test_link_targets_keeps_embeds_and_telegram_links():
    content = content_of(
        {"tag": "iframe", "attrs": {"src": "https://video.example.com/embed/1"}},
        {"tag": "p", "children": [anchor("t.me/somechannel", "channel"), anchor("tg://proxy?server=8.8.8.8", "proxy")]},
    )
    assert link_targets(content, "t\n\nchannel proxy\n") == [
        "https://video.example.com/embed/1",
        "t.me/somechannel",
        "tg://proxy?server=8.8.8.8",
    ]


def test_link_targets_gives_each_target_once_in_page_order():
    content = content_of({"tag": "p", "children": [anchor("https://b.example.com/"), anchor("https://a.example.com/"), anchor("https://b.example.com/")]})
    assert link_targets(content, "") == ["https://b.example.com/", "https://a.example.com/"]


@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        "not json",
        "[]",
        json.dumps([{"tag": "a", "attrs": {"href": 7}, "children": ["x"]}]),
        # JSON, and not a list of nodes
        "7",
        "null",
        '"https://example.com/"',
        json.dumps({"tag": "a", "attrs": {"href": "https://example.com/"}}),
        # JSON that Python will not read: a number of more digits than it
        # converts, and brackets nested deeper than it follows
        pytest.param("[" + "1" * 4301 + "]", id="a number of 4,301 digits"),
        pytest.param("[" * 100_000 + "]" * 100_000, id="100,000 brackets deep"),
    ],
)
def test_content_nobody_can_read_has_no_link_targets_and_no_hrefs(content):
    assert link_targets(content, "text") == []
    assert page_hrefs(content_nodes(content)) == ([], 0)
    assert page_anchors(content_nodes(content)) == ([], [], 0)


def test_page_hrefs_gives_every_href_in_page_order_and_counts_the_ones_in_a_list_item():
    nodes = [
        {"tag": "p", "children": ["see ", anchor("https://b.example.com/"), anchor("/Some-Title-10-12")]},
        # a picture is on the page; it is not where the page leads
        {"tag": "img", "attrs": {"src": "https://pictures.example.com/a.jpg"}},
        {
            "tag": "ul",
            "children": [
                {"tag": "li", "children": [anchor("https://a.example.com/"), {"tag": "b", "children": [anchor("https://b.example.com/")]}]},
                {"tag": "li", "attrs": {"href": "https://c.example.com/"}},
                # in the list and in none of its items
                anchor("https://d.example.com/"),
            ],
        },
        anchor("#top"),
    ]
    assert page_hrefs(nodes) == (
        ["https://b.example.com/", "/Some-Title-10-12", "https://a.example.com/", "https://b.example.com/", "https://c.example.com/", "https://d.example.com/", "#top"],
        3,
    )
    # page_anchors is the one walk: the same hrefs, and what each of them
    # shows, the words inside tags in it included. A link with no words shows ""
    assert page_anchors(nodes) == (
        page_hrefs(nodes)[0],
        ["Download here", "Download here", "Download here", "Download here", "", "Download here", "Download here"],
        3,
    )
    handle = {"tag": "a", "attrs": {"href": "https://b.example.com/"}, "children": ["@some", {"tag": "b", "children": ["_shop", {"tag": "i", "children": ["_bot"]}]}, 7, None]}
    # Words belong to the nearest link around them: a link inside a link has
    # its own, and they are not the outer one's as well
    outer = {"tag": "a", "attrs": {"href": "/outer"}, "children": ["before ", anchor("/inner", "inside"), " after"]}
    assert page_anchors(["loose words ", handle, outer]) == (
        ["https://b.example.com/", "/outer", "/inner"],
        ["@some_shop_bot", "before  after", "inside"],
        0,
    )
    # What link_targets is handed is the same parse, and it reads it the same
    assert link_targets(nodes, "") == link_targets(json.dumps(nodes), "")
    # A stack, not recursion: nodes 5,000 deep, with the list item at the top
    deep = anchor("https://deep.example.com/")
    for _ in range(5000):
        deep = {"tag": "b", "children": [deep]}
    assert page_hrefs([{"tag": "li", "children": [deep]}]) == (["https://deep.example.com/"], 1)
    assert page_anchors([{"tag": "li", "children": [deep]}]) == (["https://deep.example.com/"], ["Download here"], 1)
    # and links 5,000 deep, each with words of its own: every word is put
    # with one link, so the work does not grow with the depth
    nested = "x"
    for n in range(5000):
        nested = {"tag": "a", "attrs": {"href": f"/{n}"}, "children": [f"w{n}", nested]}
    hrefs, shown, _in_list = page_anchors([nested])
    assert (hrefs[0], shown[0], hrefs[-1], shown[-1]) == ("/4999", "w4999", "/0", "w0x")
    # Whoever posts the page chooses the JSON: nothing here is a link, and nothing raises
    odd = [
        None,
        7,
        "https://text.example.com/",
        [anchor("https://in-a-list.example.com/")],
        {"tag": "a"},
        {"tag": "a", "attrs": None},
        {"attrs": ["href"]},
        {"attrs": "href"},
        {"attrs": {"href": 7}},
        {"attrs": {"href": ""}},
        {"attrs": {"href": None}},
        {"attrs": {"href": ["https://x.example.com/"]}},
        {"children": "https://x.example.com/"},
        {"children": {"attrs": {"href": "https://x.example.com/"}}},
        {"children": None},
        {"tag": ["li"], "attrs": {"href": "https://kept.example.com/"}},
    ]
    assert page_hrefs(odd) == (["https://kept.example.com/"], 0)
    assert page_anchors(odd) == (["https://kept.example.com/"], [""], 0)


def test_score_snapshot_parses_the_content_once_and_every_rule_about_links_reads_that_parse(monkeypatch):
    parsed = []

    def counted_loads(*args, **kwargs):
        parsed.append(args)
        return json.loads(*args, **kwargs)

    # classify's own name for the module is replaced, not the module's
    # function: nobody else's json.loads is counted or changed
    monkeypatch.setattr(graphwatch.classify, "json", SimpleNamespace(loads=counted_loads))

    def stored(nodes, resolver=0):
        text = page_text({"title": "Title", "description": "", "content": nodes})
        result = score_snapshot((7, 3, "Title", "", text, json.dumps(nodes)), frozenset(), THRESHOLD)
        assert result[:4] == (7, 3, resolver, False)
        return result[5], result[6]

    chain = [{"tag": "p", "children": ["more: "] + [anchor(f"/Some-Title-10-12-{n}", "next ") for n in range(10)]}]
    assert stored(chain) == (
        [("telegraph_link_chain", 4, "10 of 10 links", 1)],
        [("telegraph_funnel", 4, True, True)],
    )
    assert len(parsed) == 1
    # The list-item count gets there too: the same 40 links are a farm, and
    # inside list items they are a reference list
    links = [anchor(url, "book ") for url in sites(40, 10)]
    assert [name for name, *_rest in stored(links)[0]] == ["link_farm"]
    assert stored([{"tag": "ul", "children": [{"tag": "li", "children": [link]} for link in links]}]) == ([], [])
    # A picture or an embed from another site is not a link: the text beside
    # it is still prose. The same address behind a word is a link
    picture = {"tag": "img", "attrs": {"src": "https://pictures.example.com/a.jpg"}}
    embed = {"tag": "iframe", "attrs": {"src": "https://video.example.com/embed/1"}}
    assert stored([SENTENCE * 20, picture, embed])[1] == [("prose", 4, True, True)]
    # and since the second round the text beside one link out is an article
    assert stored([SENTENCE * 20, anchor("https://pictures.example.com/a.jpg", "a picture")])[1] == [("article", 4, True, True)]
    # What each link shows gets there: a bot's handle over an app on a free
    # host. And the text does: the feed bot's line is looked for in it
    # (a handle takes a point off the resolver score, as it always has)
    lure = stored(["bonus: ", anchor("https://bonus-app.github.io/start", "@some_shop_bot")], resolver=-1)
    assert ("handle_over_outside_link", 2, "1 link", 1) in lure[0]
    assert ("phishing", 4, True, True) in lure[1]
    card = stored(["A card of the feed. ", anchor(OUT, "Source"), "\n" + FOOTER_LINE])
    assert card == ([("feed_footer", 4, "1 link", 1)], [("article", 4, True, True)])
    assert len(parsed) == 7
    # and it is the text, title included, that is handed over, not the body:
    # one phrase of a download block in the title and one under it
    titled = "Информация о файле"
    block = score_snapshot((7, 3, titled, "", titled + "\n\nСкачано раз: 120, смотрите ниже\n", "[]"), frozenset(), THRESHOLD)
    assert block[5] == [("download_block", 4, "2 of 6 phrases", 1)]


def test_a_lure_with_hyperlinked_text_gets_the_file_link_and_not_prose():
    # The page the review found: a paragraph, a link behind "Download here",
    # and filler. It was labelled prose and nothing else.
    body = "Free game, full version. Download here " + "filler " * 600
    text = text_of("Game", "", body)
    links = ["https://files.example.com/setup.exe"]
    hits = classify_page("Game", "", text, computed_rules(body, None, links), links=links)
    labels = labels_for(category_scores(hits))
    assert "malware_delivery" in labels
    assert "prose" not in labels


# --- the fingerprint: what tells classify that the stored scores are still good ---


def test_the_fingerprint_covers_the_threshold_the_versions_and_every_file_a_score_is_worked_out_by(tmp_path, monkeypatch):
    assert fingerprint(4) == fingerprint(4)
    assert fingerprint(5) != fingerprint(4)
    assert fingerprint(4, "other code") != fingerprint(4)
    # A Python or Unicode upgrade changes what a pattern matches
    before = fingerprint(4)
    monkeypatch.setattr(sys, "version", sys.version + " rebuilt")
    assert fingerprint(4) != before
    monkeypatch.undo()
    monkeypatch.setattr(unicodedata, "unidata_version", "1.0.0")
    assert fingerprint(4) != before
    monkeypatch.undo()
    # The code is what this process loaded: read once, and above the imports
    # that load it, so that a deploy in between can only make it too old
    package = Path(graphwatch.classify.__file__).parent
    assert CODE == scoring_code(package)
    source = (package / "classify.py").read_text(encoding="utf-8")
    assert 0 < source.index("\nCODE = scoring_code(") < source.index("\nfrom graphwatch.")
    # Which files a score is worked out by is read off the imports, starting
    # from classify.py: a module imported there tomorrow has to be listed too
    found, to_read = set(), ["classify"]
    while to_read:
        name = to_read.pop()
        if name in found:
            continue
        found.add(name)
        for node in ast.walk(ast.parse((package / f"{name}.py").read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("graphwatch."):
                to_read.append(node.module.split(".")[1])
            elif isinstance(node, ast.Import):
                to_read += [alias.name.split(".")[1] for alias in node.names if alias.name.startswith("graphwatch.")]
    assert {f"{name}.py" for name in found} == set(SCORING_FILES)
    # One of them is data: the word list recovery_phrase reads. It is the
    # published list to the byte, 2,048 words, each of them once
    assert "bip39.py" in SCORING_FILES
    assert hashlib.sha256(("\n".join(ENGLISH) + "\n").encode("ascii")).hexdigest() == ENGLISH_SHA256
    assert len(ENGLISH) == len(set(ENGLISH)) == 2048
    # One changed byte in any of them is other code. The files are copied
    # first: the test never writes to the package.
    for name in SCORING_FILES:
        shutil.copy(package / name, tmp_path / name)
    same = scoring_code(tmp_path)
    assert same == CODE
    for name in SCORING_FILES:
        with (tmp_path / name).open("a", encoding="utf-8") as copy:
            copy.write("# a comment\n")
        changed = scoring_code(tmp_path)
        assert changed != same, name
        same = changed
