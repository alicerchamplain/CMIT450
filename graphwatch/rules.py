"""Clases and functions for threat scoring rules"""

import base64
import binascii
import codecs
import functools
import ipaddress
import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from graphwatch.bip39 import ENGLISH
from graphwatch.decode import (
    BYTE_DECODERS,
    URLSAFE_TO_STANDARD,
    as_text,
    decode_base64_pointer,
    decode_pointer,
)

WHERE = frozenset(["title", "description", "text", "body", "page", "computed"])

# Score Threshold
THRESHOLD = 4

# Every category a rule can count towards, in the order that picks a page's
# primary label: the first category in this tuple that a page is labelled
# with is the one it is counted under when each page is counted once.
CATEGORIES = (
    "resolver",
    "template_spam",
    "pointer",
    "encoded_blob",
    "leaked_credentials",
    "proxy_list",
    "malware_delivery",
    "fraud_market",
    "crypto_lure",
    "phishing",
    "doxx",
    "telegram_funnel",
    "telegraph_funnel",
    "seo_spam",
    "placeholder",
    "prose",
    # Decided 6 December: prose stays text with no link out. An article, or a
    # card of one, is counted under a name of its own, right after it: long
    # text that carries a few links, an RSS bot's excerpt with the link to its
    # source however short, and a page copied whole from a site
    "article",
)

# The categories that are intelligence. The rest are noise, which is named
# so that it can be subtracted.
INTELLIGENCE = frozenset(
    [
        "resolver",
        "pointer",
        "encoded_blob",
        "leaked_credentials",
        "proxy_list",
        "malware_delivery",
        "fraud_market",
        "crypto_lure",
        "phishing",
        "doxx",
    ]
)

# Computed rules: body length limits
EMPTY_BODY_CHARS = 20
# 3,000 until 6 December. On the 200 development pages any line from 390 to
# 773 gives the same labels, so 750 rests on one page; on the backup of 23
# November 700 takes 537 more pages and 600 takes 2,858
LONG_TEXT_CHARS = 750
# A long text may link to its next part, which is another Telegraph page.
# With more such links than this it is a page of links with text around
# them. On the backup of 23 November 2,683 long texts have one or two (2,552
# of them only to pages under their own title, the chapters of one story) and
# 158 have three to nine, 153 of them only to other titles
LONG_TEXT_MAX_PAGE_LINKS = 2
# A long text that gives passwords is a sheet of accounts, not a story. One
# password label can be a line of a story or of a guide; two or more, or as
# many hashed secrets as some_secrets counts, make a sheet. On the backup 29
# long texts have two labels or more and 54 count the secrets
ACCOUNT_SHEET_MIN_LABELS = 2
SOME_SECRETS_MIN_MATCHES = 3

# Computed rules: where a page leads (plan/rule-refinement-plan-2026-12-06.md)
# telegraph_link_chain: this many links to other Telegraph pages, and they are
# half of all the page's links or more. 117,646 pages on the backup
CHAIN_MIN_LINKS = 10
# telegraph_hop: fewer links than a chain (ten is one), every one to a
# Telegraph page, over a short body. 2,956 pages. At 1,000 characters it
# takes 531 more and with them a chapter that links to its next part, which
# is prose
HOP_MAX_LINKS = 9
HOP_MAX_BODY_CHARS = 200
# telegram_only_links: every link goes to Telegram, over a short body: this
# many characters at most, counted after stripping. 363,146 pages, 237,550 of
# them template_spam already
TELEGRAM_ONLY_MAX_BODY_CHARS = 1000
# link_farm: this many different links out, to this many sites. 32,273 pages;
# from 20 to 60 links and 5 to 20 sites the count runs from 25,971 to 33,126.
# Not when half of the links or more are in list items: 18 pages go. The one
# of them that was read is a reference list
FARM_MIN_LINKS = 40
FARM_MIN_HOSTS = 10
# link_list_body: this many different links out, on any number of sites, and
# their addresses are this much of the body. 362 pages that link_farm does
# not take; at 10 links it is 661
LINK_LIST_MIN_LINKS = 20
LINK_LIST_URL_PERCENT = 70
# affiliate_stub: the one link's query holds this many values that are a
# number and nothing else, the ids a redirect counts its clicks by. 660 pages
STUB_MIN_NUMERIC_VALUES = 3
# and the link is no longer than this, so a query the poster made 64 KB long
# is not read at all
STUB_MAX_URL_CHARS = 2000

# Computed rules of the second round (plan/rule-refinement-plan-2026-12-06.md,
# section 9). Counts are of the backup of 23 November, 716,633 pages
#
# long_text_few_links: an article is over this many characters of text with a
# link out, and at least this many characters to each link it has. A typed
# address and an href are both links, and one that is both is one link,
# whatever full stop or bracket the sentence puts behind the typed one.
# 11,292 pages, 6,467 of them under one title. The guards it shares with
# long_text_no_link keep 852 more out: 731 with three or more links to other
# Telegraph pages, 120 sheets of accounts and 1 that is both. 200 more have a
# link that goes to Telegram by its host and is not spelled t.me/ in small
# letters. Between 400 and 750 characters a link there are 2,813 more pages,
# which nobody read.
# 800 is the line the audit drew (its step 10) and no count stands behind it:
# prose came down to 750 afterwards and this did not follow, so 78 pages of
# 751 to 800 characters with one link out get neither label. It has to stay
# at LONG_TEXT_CHARS or above: the guards the two rules share are worked out
# only past that line
FEW_LINKS_MIN_CHARS = 800
FEW_LINKS_CHARS_PER_LINK = 750
# feed_footer: the line an RSS-to-Telegraph bot ends every card with. The
# whole line is "Generated by RSStT. The copyright belongs to the original
# author."; what is looked for is its start, which names the bot, as fold()
# leaves it. 1,443 pages on 158 titles; one of them has the start and not
# the whole line
FEED_FOOTER = "generated by rsstt"
# and the card has this many different links out at most: the bot's own
# project and the source are two. 44 pages with the line have six or more,
# and the one of them that was read is a reference list
FEED_MAX_LINKS = 5
# copied_site_links: this many links that are paths of the site a page was
# copied from, like /news/7. They lead nowhere on Telegraph. 4,464 pages,
# 4,387 of them under one title; 3,524 are long_text_few_links as well. The
# count hardly moves with the line: 4,687 pages at 3 links, 4,571 at 4,
# 4,352 at 6 and 4,013 at 10
SITE_LINKS_MIN = 5
# Where Telegraph keeps a page's own pictures: a path under it is not a
# site's
PICTURE_PATH = "/file/"
# download_block: six fixed phrases of one download-page template,
# lower-cased: "file checked", "place in the rating", "link to the download",
# "downloaded N times", "about the file", "download here". This many
# different ones make the block. 18 pages, and every one holds all six: 30
# more pages hold one phrase and none holds two to five, so any line from 2
# to 6 takes the same 18 and a line at 1 takes 48
FILE_INFO_PHRASES = (
    "файл проверен",
    "место в рейтинге",
    "ссылка на загрузку",
    "скачано раз",
    "информация о файле",
    "загрузить здесь",
)
DOWNLOAD_BLOCK_MIN_PHRASES = 2
# recovery_phrase: a wallet's recovery phrase is 12 to 24 words of the
# BIP-0039 list. This many list words in a row, and this many different ones
# among them: the list holds everyday words, and 14 pages have twelve in a
# row with fewer different ones (unread). 5 pages
RECOVERY_MIN_WORDS = 12
RECOVERY_MIN_DIFFERENT = 10
# A run that follows the list's own order is the list, posted as it is
# published, and not a phrase. It is one when this many in a hundred of its
# steps from a word to the next go up the list. One page on the backup posts
# the list: 14 runs of 16 to 465 words, and the least ordered of them goes up
# on 26 of its 27 steps. The six runs on the five pages with a phrase go up
# on 4 to 6 of 11 steps and on 10 to 12 of 23. A phrase of twelve words
# picked by chance goes up on ten steps or more nine times in a million
RECOVERY_LIST_ORDER_PERCENT = 90
# Each word of the list and its place in it
RECOVERY_WORDS = {word: place for place, word in enumerate(ENGLISH)}

# price_list: this many prices make a page a shop's listing. 4,125 pages on
# the backup of 23 November, 4,113 of them under one shop title. At 5 prices
# 21 of the 25 hits outside that title were finance news and price tables
PRICE_LIST_MIN_PRICES = 10
# price_list_repeated_link: or this many prices, on a page that puts one link
# out behind this many of its words, the way a shop puts its own address
# behind every "buy". 81 more pages, all under the shop title
PRICE_LINK_MIN_PRICES = 5
PRICE_LINK_MIN_REPEATS = 5

# long_text_no_link, the guards. An encoded body is not prose: this share of
# the body or more sits in ASCII runs with no whitespace of this length or
# more. It takes the label off 470 pages; counting runs from 100 characters
# took it off 54 more whose body is not encoded
ENCODED_RUN_CHARS = 200
ENCODED_SHARE = 0.5
# A pasted listing is not prose: this many lines that are not empty, and this
# many in a hundred of them shorter than a sentence. 474 pages
LISTING_MIN_LINES = 50
LISTING_SHORT_LINE_CHARS = 30
LISTING_SHORT_PERCENT = 80

# Common TLDs, useful for checking if a string contains a domain
TLD = (
    "(?:com|net|org|edu|gov|mil|info|biz|pro|dev|app|io|me|su|online|site|xyz|top"
    "|club|shop|store|cloud|tech|ua|ru|by|kz|jp|de|uk|fr|it|es|pl|cz|nl|us|ca|cn"
    "|in|br|tr|ir|kr|tv|cc|ws|to|ly|ai|co|eu|asia|life|live|world|space|website"
    "|fun|icu|link|pw|st|tk|ml|ga|cf|gq)"
)

# Regex for detecting domains/hosts
# (?:[a-z0-9-]+\.)+ : one or more labels, each followed by a dot
# TLD               : a known top-level domain
HOST = rf"(?:[a-z0-9-]+\.)+{TLD}"

# HOST compiled for whole-string checks: HOST_PATTERN.fullmatch(s)
HOST_PATTERN = re.compile(HOST, re.IGNORECASE)

# Regex for a port number on the end of a host or IP
# :       : the separator
# \d{1,5} : one to five digits
# $       : at the very end
PORT_PATTERN = re.compile(r":\d{1,5}$")

# Regex for detecting Gamaredon fake userinfo strings like onmedservice[.]com[.]ua@opportunizz[.]pro
# (?<![\w.@-]) : not preceded by a word char, dot, @ or hyphen
# (HOST)@(HOST): a hostname on BOTH sides of the @
# (?![\w@-])   : the right host ends here
USERINFO_SPOOF_PATTERN = re.compile(
    rf"(?<![\w.@-])({HOST})@({HOST})(?![\w@-])", re.IGNORECASE
)

# Regex for detecting the same spoof in a title whatever the decoy's ending,
# like primewire[.]ag@agfc[.]harper18[.]workers[.]dev
# The left side is bait and can be any site, so only the right side, the real
# destination, has to end in a known TLD. Titles only: in body text this
# shape is mostly email addresses like first.last@provider.
# (?<![\w.@-])                  : not preceded by a word char, dot, @ or hyphen
# ((?:[a-z0-9-]+\.)+[a-z]{2,})  : the decoy, any dotted name
# @(HOST)                       : the destination, a hostname with a known TLD
# (?![\w@-])                    : the right host ends here
TITLE_SPOOF_PATTERN = re.compile(
    rf"(?<![\w.@-])((?:[a-z0-9-]+\.)+[a-z]{{2,}})@({HOST})(?![\w@-])", re.IGNORECASE
)

# The spoof, and after it the unlisted-decoy form of it, without groups, for
# the two patterns below
SPOOF = rf"(?<![\w.@-])(?:{HOST})@(?:{HOST})(?![\w@-])"
ANY_DECOY_SPOOF = rf"(?<![\w.@-])(?:(?:[a-z0-9-]+\.)+[a-z]{{2,}})@(?:{HOST})(?![\w@-])"

# Regex for detecting the spoof where it is a spoof and not an email address
# host@host is also what name.com@gmail.com looks like. A spoof only works in
# a URL, so it is counted in the three places the actor's pages put it:
# (?:(?<=://)|(?<=\?))SPOOF : right after a scheme, or after the ? of the
#                             pointer title, 207.246.108.214?decoy@destination/!...
# SPOOF(?=/)                : or with a path after it, decoy@destination/
# \ASPOOF$                  : or as the whole first line of the text, which is the title
#                             (re.MULTILINE lets $ match at the end of that line)
SPOOF_URL_PATTERN = re.compile(
    rf"(?:(?<=://)|(?<=\?)){SPOOF}|{SPOOF}(?=/)|\A{SPOOF}$",
    re.IGNORECASE | re.MULTILINE,
)

# The same three places for a title whose decoy ends in a TLD outside the list
# \AANY_DECOY_SPOOF\s*\Z   : here the whole title, since this pattern only reads titles
TITLE_SPOOF_URL_PATTERN = re.compile(
    rf"(?:(?<=://)|(?<=\?)){ANY_DECOY_SPOOF}|{ANY_DECOY_SPOOF}(?=/)"
    rf"|\A{ANY_DECOY_SPOOF}\s*\Z",
    re.IGNORECASE,
)

# Hosts that hand out mailboxes. The right side of a spoof is the actor's own
# server, so host@host with one of these on the right is an email address.
MAILBOX_PROVIDERS = (
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "ymail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "web.de",
    "proton.me",
    "protonmail.com",
    "tutanota.com",
    "mail.com",
    "mail.ru",
    "bk.ru",
    "list.ru",
    "inbox.ru",
    "internet.ru",
    "yandex.ru",
    "yandex.com",
    "yandex.ua",
    "ya.ru",
    "rambler.ru",
    "ukr.net",
    "i.ua",
    "meta.ua",
    "qq.com",
    "163.com",
)

# Regex for detecting an IP that opens a title
# The pointer title leads with its address: 207.246.108.214?decoy@destination/!...
# A title with an address further in is a sentence, like Patch 1.12.1.5.
# (?:\A                  : the IP is the first thing in the title,
#   |(?<=\Ahttp://)      : or the first thing after a scheme
#   |(?<=\Ahttps://))
# \d{1,3}(?:\.\d{1,3}){3} : four groups of 1 to 3 digits
# (?![\d.])             : not followed by more digits or dots
TITLE_IP_PATTERN = re.compile(
    r"(?:\A|(?<=\Ahttp://)|(?<=\Ahttps://))\d{1,3}(?:\.\d{1,3}){3}(?![\d.])",
    re.IGNORECASE,
)

# Regex for detecting s3 storage keys used by Gamaredon
# /!   : the storage-key marker
# \S+  : the hashed key and whatever follows up to whitespace
STORAGE_KEY_PATTERN = re.compile(r"/!\S+")

# Regex for detecting email addresses
# [\w.+-]+@HOST : any email-shaped token
EMAIL_PATTERN = re.compile(rf"(?<![\w.+@-])[\w.+-]+@{HOST}(?![\w@-])", re.IGNORECASE)

# Regex for detecting IPs
# (?<![\w.])          : not inside a longer dotted number or a word, so the
#                       version string v2.22.23.12 is not an IP
# \d{1,3}(?:\.\d{1,3}){3} : four groups of 1 to 3 digits
# (?![\d.])           : not followed by more digits or dots
IP_PATTERN = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


# Regex for detecting base64 strings
# (?<![A-Za-z0-9+/=]) : start of a token
# [A-Za-z0-9+/]{2,}={1,2} : base64 body then one or two padding characters
# (?![A-Za-z0-9+/=])  : end of the token
BASE64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{2,}={1,2}(?![A-Za-z0-9+/=])"
)

# Regex for detecting base64 strings that need no padding
# Base64 only pads when the original length is not a multiple of 3, so
# 45.77.93.187 (12 characters) encodes to NDUuNzcuOTMuMTg3 with no = at all.
# (?<![A-Za-z0-9+/=])      : start of a token
# (?:[A-Za-z0-9+/]{4}){3,} : twelve or more base64 characters in groups of four
# (?![A-Za-z0-9+/=])       : end of the token
UNPADDED_BASE64_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){3,}(?![A-Za-z0-9+/=])"
)

# Either kind of base64 token: padded first, then unpadded
ENCODED_TOKEN_PATTERN = re.compile(
    f"{BASE64_PATTERN.pattern}|{UNPADDED_BASE64_PATTERN.pattern}"
)

# Regex for detecting the default API title
# ^Hello,\+world!$ : The createPage API example
API_SAMPLE_PATTERN = re.compile(r"^Hello,\+world!$")

# Regex for detecting Telegram invite links / telegram channel links
# t\.me/ or telegram\.me/ : a Telegram link
# (?<![\w@])@[A-Za-z]\w{4,31}\b : a Telegram @handle
TELEGRAM_PATTERN = re.compile(
    r"(?:t\.me/|telegram\.me/|(?<![\w@])@[A-Za-z]\w{4,31}\b)", re.IGNORECASE
)

# --------------------------------------------------------------------------
# Patterns for the category rules (plan/classification-plan-2026-11-15.md)
# They read the text as it is stored, so a secret is already SECRET{hex}
# --------------------------------------------------------------------------

# Regex for a secret that redaction hashed, with the login in front of it if it has one
# (?:[\w.+@-]{1,64}:)? : optional, a login and its colon right before the secret,
#                     like Size:SECRET{...}; counted_secret decides if it counts.
#                     At most 64 characters, so a long run with no colon in it
#                     is not walked again from every one of its characters
# (?<!/)            : not right behind a slash. That is a hashed id as a
#                     segment of a link's path, /item/SECRET{...}, which
#                     token_in_path counts: counted here too, one fact made a
#                     label on 132 pages, 129 of them link farms. It is also
#                     a proxy link's user id, ://SECRET{...}, which is hashed
#                     too but is a proxy and not a leaked account (until 6
#                     December the pattern refused only that one, as (?<!://))
# (?<!secret=)      : not a Telegram proxy link's secret, for the same reason
# SECRET\{          : the marker redact.py writes
# [0-9a-f]{64}\}    : the HMAC hex and the closing brace
HASHED_SECRET_PATTERN = re.compile(
    r"(?:[\w.+@-]{1,64}:)?(?<!/)(?<!secret=)SECRET\{[0-9a-f]{64}\}"
)

# The labels redact.py hashes a value after. A secret behind one of these is
# a password; a secret behind any other word and a colon is the bare
# login:password shape, which is also what Size:400MB looks like.
SECRET_LABELS = ("password", "passwd", "pass", "pwd", "пароль", "api_hash")

# Regex for one line of a combo list, email:password with the password hashed
# [\w.+-]{1,64}@        : the local part and the @. At most 64 characters, which
#                         is the longest a local part can be, so a long run with
#                         no @ in it is not walked again from every character
# [\w-]+(?:\.[\w-]+)+   : the domain, two or more labels
# :SECRET\{             : the colon and the start of the hashed password
COMBO_LINE_PATTERN = re.compile(r"[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+:SECRET\{")

# Regex for a Telegram API credential pair, in either order
# api_id[\s\S]{0,200}?api_hash : api_id, then api_hash within 200 characters
# api_hash[\s\S]{0,200}?api_id : or the other way round
TELEGRAM_API_PAIR_PATTERN = re.compile(
    r"api_id[\s\S]{0,200}?api_hash|api_hash[\s\S]{0,200}?api_id",
    re.IGNORECASE | re.ASCII,
)

# The three labels of a resold game account's hand-over card, one seller's
# template (decided 6 December): the account's password, the authenticator's
# key and the backup codes, each with a : or = behind it. A label that is only
# mentioned, as the card's own instructions do, has none and is not counted.
# The value is not part of the match: it is hashed (redact.py has the same
# three labels) or still in clear, and neither is evidence.
# On the backup of 23 November 11 pages hold two or more of the card's fixed
# phrases, each of them five or six, and none holds two to four. "Резервные
# коды" stands alone on 18 pages, which nobody read: at 2 one label is no
# label, and any two are
# [^\S\n]{0,3} : three spaces at most, on the label's own line
# [:=]         : the separator
PSN_PASSWORD_LABEL_PATTERN = re.compile(r"пароль от psn аккаунта[^\S\n]{0,3}[:=]", re.IGNORECASE)
# authenti(?:fi)?cator : as the card spells the word, and as it is spelled
AUTHENTICATOR_CODE_LABEL_PATTERN = re.compile(r"код authenti(?:fi)?cator[^\S\n]{0,3}[:=]", re.IGNORECASE)
BACKUP_CODES_LABEL_PATTERN = re.compile(r"резервные коды[^\S\n]{0,3}[:=]", re.IGNORECASE)

# What every match of SESSION_TOKEN_JSON_PATTERN holds: the end of its key.
# The rule's gate
SESSION_TOKEN_GATE = 'token"'

# Regex for a session or API token as a JSON value, like "accessToken":"eyJ...
# "(?:access_?token|session_?token|refresh_?token|id_?token)" : the key, whole
#                     and in its quotes, with or without the underscore. A
#                     bare "token" is left: a CSRF token and a push token
#                     are written that way too
# \s{0,4}:\s{0,4}"   : the colon and the quote that opens the value, with at
#                     most four spaces on either side
# (?:SECRET\{|eyJ)   : the value: hashed by redact.py, or a JWT left in clear,
#                     which always starts with eyJ, base64 for {"
# ASCII only: the key is a name in a program. No repeat holds another, and
# the two that there are stop at 4. 474 pages on the backup of 23 November
SESSION_TOKEN_JSON_PATTERN = re.compile(
    r'"(?:access_?token|session_?token|refresh_?token|id_?token)"\s{0,4}:\s{0,4}"(?:SECRET\{|eyJ)',
    re.IGNORECASE | re.ASCII,
)

# Regex for one http(s) URL, whole
# https?://     : the scheme
# [^\s<>"']+    : everything up to whitespace, a quote or an angle bracket
# The rules about links read one whole URL and let a check function decide.
# A pattern that looks for something inside the URL, https?://\S*autologin\S*,
# starts again at every http:// of a page that repeats it and takes seconds.
URL_TOKEN_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

# Punctuation that ends a sentence or closes a quotation, not a URL
URL_TRAILING = ".,;:!?)]}*»“”’„…"

# A URL with one of these words in it logs the reader in as someone else
AUTOLOGIN_WORDS = ("autologin", "token-login")

# Regex for a login parameter whose value redaction hashed
# [?&#]                     : the parameter starts the query, follows another, or is in the fragment
# (?:token|auth|access_token|login_token|session|sid|code) : a name like a login token's
# =SECRET\{                 : and a hashed value
# The = and the start of a hashed value. The check and the rule's gate both
# read it from here, so that one cannot be changed without the other
HASHED_LOGIN_VALUE = "=SECRET{"
HASHED_LOGIN_PARAM_PATTERN = re.compile(
    r"[?&#](?:token|auth|access_token|login_token|session|sid|code)"
    + re.escape(HASHED_LOGIN_VALUE),
    re.IGNORECASE,
)

# A hashed token as a whole path segment starts like this; the check and the gate again
PATH_TOKEN = "/SECRET{"

# What a Telegram proxy link names its server with; the check and the gate again
PROXY_SERVER = "server="

# What a link straight to something that runs ends in, and what an archive ends in
EXECUTABLE_EXTENSIONS = (".exe", ".apk", ".msi", ".scr", ".ps1", ".lnk", ".hta", ".iso")
ARCHIVE_EXTENSIONS = (".zip", ".rar", ".7z")

# Regex for a body that is one URL with a token in its query
# \A(?=\S+\Z)          : the whole body is one token: no whitespace anywhere in it.
#                         Checked first and once, so a body that has whitespace
#                         further on is turned away before the query is read
# https?://[^\s?#]+     : a URL, up to its query
# \?\S*?               : the query, as little of it as is needed
# (?:SECRET\{           : to reach a token that redaction hashed
#   |[A-Za-z0-9%_-]{16,}) : or a run of 16 or more token characters
TRACKING_URL_BODY_PATTERN = re.compile(
    r"\A(?=\S+\Z)https?://[^\s?#]+\?\S*?(?:SECRET\{|[A-Za-z0-9%_-]{16,})",
    re.IGNORECASE,
)

# Regex for a body that is a single short token: no whitespace, under 80 characters
BARE_BODY_PATTERN = re.compile(r"\A\S{4,79}\Z")

# Regex for a body under 200 characters (re.DOTALL lets . cross newlines)
SHORT_BODY_PATTERN = re.compile(r"\A.{1,199}\Z", re.DOTALL)

# Regex for a body that is one run of base64, hex or base32 characters
ENCODED_BODY_PATTERN = re.compile(r"\A[A-Za-z0-9+/=_-]{12,}\Z")

# The service domains of TUNNEL_HOST_PATTERN, each behind the dot that ends the
# poster's own label: the rule's gate
TUNNEL_HOST_GATE = (
    ".workers.dev",
    ".trycloudflare.com",
    ".ngrok.io",
    ".ngrok.app",
    ".ngrok-free.app",
    ".ngrok-free.dev",
    ".duckdns.org",
    ".ddns.net",
    ".hopto.org",
    ".zapto.org",
    ".sytes.net",
    ".serveo.net",
    ".loca.lt",
    ".portmap.io",
    ".playit.gg",
)

# Regex for a host on a tunnel or dynamic-DNS service
# (?<![\w.-])         : start of the whole hostname, not of a label inside it,
#                       so a long dotted run is read once and not once per label
# (?:[a-z0-9-]+\.)+   : one or more labels, the part the poster chose
# (?:workers\.dev|...) : the service's own domain
# (?![\w-])           : the name ends here
TUNNEL_HOST_PATTERN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9-]+\.)+"
    r"(?:workers\.dev|trycloudflare\.com|ngrok\.io|ngrok\.app|ngrok-free\.app"
    r"|ngrok-free\.dev|duckdns\.org|ddns\.net|hopto\.org|zapto\.org|sytes\.net"
    r"|serveo\.net|loca\.lt|portmap\.io|playit\.gg)(?![\w-])",
    re.IGNORECASE,
)

RAW_PASTE_GATE = (
    "pastebin.com/raw",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
)

# Regex for a link to raw paste or raw repository content
RAW_PASTE_PATTERN = re.compile(
    r"(?:pastebin\.com/raw|raw\.githubusercontent\.com|gist\.githubusercontent\.com)"
    r"[^\s<>\"']*",
    re.IGNORECASE,
)

# Every scheme PROXY_URI_PATTERN knows, with its ://
PROXY_URI_GATE = (
    "vless://",
    "vmess://",
    "ss://",
    "ssr://",
    "trojan://",
    "socks://",
    "socks5://",
    "hysteria://",
    "hysteria2://",
    "tuic://",
)

# Regex for a proxy or VPN link
# (?<![a-z0-9])   : start of the scheme, so the ss:// inside wss:// is not one
# (?:vless|vmess|ssr?|trojan|socks5?|hysteria2?|tuic) : the scheme
# ://             : the scheme separator
PROXY_URI_PATTERN = re.compile(
    r"(?<![a-z0-9])(?:vless|vmess|ssr?|trojan|socks5?|hysteria2?|tuic)://",
    re.IGNORECASE,
)

# Regex for an ip:port pair
# (?<![\w.])               : not inside a longer dotted number or a word
# \d{1,3}(?:\.\d{1,3}){3}  : four groups of 1 to 3 digits
# :\d{2,5}\b               : the colon and a port of 2 to 5 digits
IP_PORT_PATTERN = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}\b")

# Regex for a Telegram proxy link, MTProto or SOCKS, with its whole query
# (?:t\.me/|tg://)   : the link, web or app form
# (?:proxy|socks)\?  : the proxy or socks command and the ? that opens its query
# [^\s<>"']*         : the query; names_a_server checks that it has a server= in it
TELEGRAM_PROXY_PATTERN = re.compile(
    r"(?:t\.me/|tg://)(?:proxy|socks)\?[^\s<>\"']*", re.IGNORECASE | re.ASCII
)

# Regex for the JSON keys of a proxy client config
# "(?:server|port|address)" : one of the three key names, quoted
# \s*:                      : the colon that makes it a key
PROXY_CONFIG_KEY_PATTERN = re.compile(r'"(?:server|port|address)"\s*:', re.IGNORECASE)

RUN_COMMAND_GATE = (
    "powershell",
    "cmd.exe",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "invoke-webrequest",
    "frombase64string",
    "curl -",
    "wget http",
    "/bin/sh",
    "/bin/bash",
)

# Regex for a download-and-run command
RUN_COMMAND_PATTERN = re.compile(
    r"(?<![\w-])(?:powershell|cmd\.exe|mshta|rundll32|regsvr32|certutil|bitsadmin"
    r"|invoke-webrequest|frombase64string|curl -|wget http|/bin/sh|/bin/bash)",
    re.IGNORECASE,
)

# The words of PASSWORD_LABEL_PATTERN, one to a branch. "mot de passe" holds
# "pass" already; it is here so that the gate reads as the pattern does
PASSWORD_LABEL_GATE = ("pass", "pwd", "парол", "contraseña", "senha", "mot de passe")

# Regex for the label a password is written behind, like "Password: " or
# "пароль - ", in English, Russian, Spanish, Portuguese and French
# (?<![a-zа-яё])      : not inside a longer word: compass: and bypass - are
#                       not labels
# (?:pass(?:word|code)?|pwd|парол[ья]|contraseña|senha|mot de passe) : the word
# [^\S\n]{0,3}[:=–—]  : then, past three spaces at most, the colon, equals
#                       sign or dash the value follows. The spaces are on
#                       the label's own line: a line that ends in "pass" over
#                       a line that starts a list with "- " is not a label
#                       (9 pages on the backup of 23 November hit only that
#                       way, and none was labelled by it)
# |[^\S\n]{1,3}-      : or a hyphen with space before it
# |-(?:(?=SECRET\{)|(?![a-zа-яё])) : or a hyphen right behind the word, when
#                       what follows is a value redaction hashed, or is not a
#                       letter. Between the word and a letter the hyphen
#                       joins two words, pass-through and two-pass-encode,
#                       and is not a label. The pattern as the plan wrote it,
#                       any hyphen taken, hit 1,189 pages on the backup of 23
#                       November and newly labelled 377, 26 of them for two
#                       words joined; this one hits 883 and newly labels 351
# The value is not read: redaction has hashed it or will. Every repeat stops
# at 3. Of the 883 pages, 73 hold the hyphen before a hashed value; of the
# 351 labels, 9 stand beside run_command with no link to a file
PASSWORD_LABEL_PATTERN = re.compile(
    r"(?<![a-zа-яё])(?:pass(?:word|code)?|pwd|парол[ья]|contraseña|senha|mot de passe)"
    r"(?:[^\S\n]{0,3}[:=–—]|[^\S\n]{1,3}-|-(?:(?=SECRET\{)|(?![a-zа-яё])))",
    re.IGNORECASE,
)

FILE_HOST_GATE = (
    "mega.nz",
    "mediafire.com",
    "gofile.io",
    "anonfiles",
    "dropmefiles",
    "disk.yandex",
    "yadi.sk",
    "drive.google.com",
    "dropbox.com",
    "cdn.discordapp.com/attachments",
    "/releases/download/",
    "transfer.sh",
    "catbox.moe",
    "pixeldrain",
)

# Regex for a link to a file host
FILE_HOST_PATTERN = re.compile(
    r"(?:mega\.nz|mediafire\.com|gofile\.io|anonfiles|dropmefiles|disk\.yandex"
    r"|yadi\.sk|drive\.google\.com|dropbox\.com|cdn\.discordapp\.com/attachments"
    r"|/releases/download/|transfer\.sh|catbox\.moe|pixeldrain)",
    re.IGNORECASE,
)

# Regex for a Tor hidden service name
# \b(?:[a-z2-7]{56}|[a-z2-7]{16}) : a v3 name (56 base32 characters) or a v2 name (16)
# \.onion\b                       : the .onion ending
ONION_PATTERN = re.compile(
    r"\b(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b", re.IGNORECASE | re.ASCII
)

CARD_TERMS_GATE = ("cvv", "fullz", "carding", "кардинг")

# Regex for carding vocabulary
CARD_TERMS_PATTERN = re.compile(r"\b(?:cvv2?|fullz|carding)\b|кардинг", re.IGNORECASE)

STEALER_TERMS_GATE = (
    "stealer",
    "stealler",
    "стиллер",
    "стилер",
    "redline",
    "lumma",
    "vidar",
    "raccoon",
)

# Regex for stealer vocabulary and stealer family names
STEALER_TERMS_PATTERN = re.compile(
    r"stealer|stealler|стиллер|стилер|redline|lumma|vidar|raccoon", re.IGNORECASE
)

# сид[ -]фраз and wallet ?connect are two strings each here
DRAINER_TERMS_GATE = (
    "seed phrase",
    "сид фраз",
    "сид-фраз",
    "airdrop",
    "аирдроп",
    "wallet connect",
    "walletconnect",
    "metamask",
    "trust wallet",
    "drainer",
    "дрейнер",
)

# Regex for wallet-drainer and fake-airdrop vocabulary
DRAINER_TERMS_PATTERN = re.compile(
    r"seed phrase|сид[ -]фраз|airdrop|аирдроп|wallet ?connect|metamask"
    r"|trust wallet|drainer|дрейнер",
    re.IGNORECASE,
)

# Regex for a cryptocurrency wallet address
# \b0x[a-fA-F0-9]{40}\b                 : Ethereum, 0x and 40 hex characters
# \bT[1-9A-HJ-NP-Za-km-z]{33}\b         : Tron, T and 33 base58 characters
# \bbc1[a-z0-9]{25,60}\b                : Bitcoin, the bech32 form
# \b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b   : Bitcoin, the older base58 form
WALLET_ADDRESS_PATTERN = re.compile(
    r"\b0x[a-fA-F0-9]{40}\b"
    r"|\bT[1-9A-HJ-NP-Za-km-z]{33}\b"
    r"|\bbc1[a-z0-9]{25,60}\b"
    r"|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"
)

# Regex for one <input ...> tag of an HTML form, whole
# <input      : the tag opens
# [^>]*       : everything up to its closing >
INPUT_TAG_PATTERN = re.compile(r"<input[^>]*", re.IGNORECASE | re.ASCII)

# Regex for the attribute that makes an input a password field
PASSWORD_TYPE_PATTERN = re.compile(r"type\s*=\s*[\"']?password", re.IGNORECASE | re.ASCII)

FREE_HOST_GATE = (
    ".pages.dev",
    ".web.app",
    ".firebaseapp.com",
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".glitch.me",
    ".repl.co",
    ".onrender.com",
    ".herokuapp.com",
    ".000webhostapp.com",
    ".weebly.com",
    ".blogspot.com",
    ".wixsite.com",
)

# Regex for a host on a free hosting service, same shape as TUNNEL_HOST_PATTERN
FREE_HOST_PATTERN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9-]+\.)+"
    r"(?:pages\.dev|web\.app|firebaseapp\.com|vercel\.app|netlify\.app|github\.io"
    r"|glitch\.me|repl\.co|onrender\.com|herokuapp\.com|000webhostapp\.com"
    r"|weebly\.com|blogspot\.com|wixsite\.com)(?![\w-])",
    re.IGNORECASE,
)

SHORTENER_GATE = (
    "bit.ly/",
    "clck.ru/",
    "tinyurl.com/",
    "cutt.ly/",
    "is.gd/",
    "goo.su/",
    "vk.cc/",
    "rb.gy/",
    "shorturl.at/",
    "tiny.cc/",
    "ow.ly/",
)

# Regex for a link through a URL shortener
# (?<![\w.-])        : start of the hostname, so habit.ly/ is not bit.ly/
# (?:bit\.ly|...)    : the shortener
# /\w                : and a path, which is what makes it a link
SHORTENER_PATTERN = re.compile(
    r"(?<![\w.-])(?:bit\.ly|clck\.ru|tinyurl\.com|cutt\.ly|is\.gd|goo\.su|vk\.cc"
    r"|rb\.gy|shorturl\.at|tiny\.cc|ow\.ly)/\w",
    re.IGNORECASE,
)

# Regexes for the field names of an identity document, one per field. Since
# 6 December the passport and the birth date count only with a value behind
# them: a page that names the document and gives none is not a page about a
# person. The two rules went from 1,599 pages to 646 on the backup of 23
# November.
# The value is asked for in a look-ahead, (?=...), and is never part of the
# match: what a rule matches is stored as its evidence, and a doxx hit keeps
# the name of the field and nothing of the person
# паспорт                : the field name
# (?=[^\n]{0,30}?\d{2})  : and two digits within 30 characters on the same
#                          line, as few characters as it takes to reach them
PASSPORT_FIELD_PATTERN = re.compile(r"паспорт(?=[^\n]{0,30}?\d{2})", re.IGNORECASE)
REGISTRATION_FIELD_PATTERN = re.compile(r"прописк", re.IGNORECASE)
# дата рождения               : the field name
# (?=\W{0,6}\d{1,2}[./\s-])  : then, past six characters of punctuation and
#                               space at most, a day or a month: one or two
#                               digits and a separator. A year alone is not one
BIRTH_DATE_FIELD_PATTERN = re.compile(r"дата рождения(?=\W{0,6}\d{1,2}[./\s-])", re.IGNORECASE)
ADDRESS_FIELD_PATTERN = re.compile(r"адрес проживания", re.IGNORECASE)
# An email address behind its field name, like "E-mail: name@mail.example".
# An address alone is on any contact page; behind its field name it is a line
# of a form about a person, a resume for one (decided 6 December). On the 200
# development pages seven of the eight pages with the field are dumps of
# accounts, so at 2 the field alone labels nothing
# (?<![^\W_])                   : not inside a longer word, like freemail: no
#                                 letter or digit stands before the field name
# (?:e-?mail|почта|емейл|мыло)  : the field name, in English or Russian
# (?=-?                         : then, in a look-ahead as above, so that the
#                                 address is never part of the match: a
#                                 hyphen, as some forms put one right behind
#                                 the field name,
#    [^\w.+@-]                  : and a character that ends the field name
#                                 and cannot be in an address's name, a
#                                 colon, a space or a line end for one. With
#                                 a letter, a dot or another hyphen there the
#                                 word is the start of the address itself,
#                                 as in email-support@mail.example
#    \W{0,5}                    : five more of punctuation and space at most,
#    [\w.+-]{1,64}@             : the name, 64 characters at most, and the @
#    [\w-]{1,63}\.[\w-])        : and a host: a first label, a dot, and the
#                                 start of the next label
# Every repeat is bounded. 1,200 pages on the backup of 23 November, and 61
# of them get the doxx label by it. 69 more hold the word only as the start
# of an address (66), inside a longer word (2) or before a full stop (1), and
# none of those got the label
EMAIL_FIELD_PATTERN = re.compile(
    r"(?<![^\W_])(?:e-?mail|почта|емейл|мыло)(?=-?[^\w.+@-]\W{0,5}[\w.+-]{1,64}@[\w-]{1,63}\.[\w-])",
    re.IGNORECASE,
)

# Regex for a Telegram invite link
TELEGRAM_INVITE_PATTERN = re.compile(r"t\.me/(?:\+|joinchat/)[\w-]+", re.IGNORECASE)

# Regex for a link to a Telegram bot: bot usernames have to end in "bot"
TELEGRAM_BOT_PATTERN = re.compile(r"t\.me/\w+bot\b", re.IGNORECASE)

# Regex for a Telegram @handle
# (?<![\w@])   : not inside an email address or a spoof
# @[A-Za-z]\w{4,31}\b : @, a letter, then 4 to 31 more word characters
TELEGRAM_HANDLE_PATTERN = re.compile(r"(?<![\w@])@[A-Za-z]\w{4,31}\b")

# Regex for a Telegram @handle that is the whole of what a link shows
# @[A-Za-z]          : @ and a letter
# [A-Za-z0-9_]{4,31} : then 4 to 31 more of the characters Telegram allows in
#                      a name. ASCII only: a name with a letter of another
#                      alphabet in it is no name on Telegram (with \w in its
#                      place the rule takes the same 8,021 pages of the
#                      backup of 23 November)
# Run with fullmatch, so a longer text is turned away at its 34th character
LINK_HANDLE_PATTERN = re.compile(r"@[A-Za-z][A-Za-z0-9_]{4,31}")

ADULT_AD_TERMS_GATE = ("порно", "porn", "секс", "слив", "intim", "эскорт")

# Regex for the vocabulary of the "sliv" and VIP-bot adverts
ADULT_AD_TERMS_PATTERN = re.compile(r"порно|porn|секс|слив|intim|эскорт", re.IGNORECASE)

# Regex for the file hosts that movie-link spam points at
MOVIE_LINK_TERMS_PATTERN = re.compile(r"mdisk|terabox", re.IGNORECASE)

# pin-?up is two strings here
CASINO_TERMS_GATE = (
    "casino",
    "казино",
    "1xbet",
    "1win",
    "vavada",
    "букмекер",
    "pinup",
    "pin-up",
)

# Regex for casino and betting brand names
CASINO_TERMS_PATTERN = re.compile(
    r"casino|казино|1xbet|1win|vavada|букмекер|pin-?up", re.IGNORECASE
)

# Regex for one price in dollars, like $12.99 or $ 1,50
# \$ ?           : the sign, and one space at most
# \d{1,5}        : the dollars, five digits at most
# [.,]\d{2}      : a point or a comma and the cents
# (?!\d)         : and no third decimal: $1.999 is a rate, not a price
# Every repeat is bounded, and nothing is read before the sign is found
PRICE_PATTERN = re.compile(r"\$ ?\d{1,5}[.,]\d{2}(?!\d)")


# Regex for a relative link to another Telegraph page, whole, like
# /Some-Title-03-14-2: a page's path is its title, month and day, and a
# counter when the title was taken that day
# /[^/?#\s]{1,300}          : one path segment, the title
# -(?:0[1-9]|1[0-2])        : the month
# -(?:0[1-9]|[12]\d|3[01])  : the day
# (?:-\d{1,7})?            : the counter
# Every repeat is bounded, and is_page_link refuses a longer link unread
PAGE_LINK_PATTERN = re.compile(
    r"/[^/?#\s]{1,300}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:-\d{1,7})?"
)
# The longest link the pattern can match is 315 characters
PAGE_LINK_MAX_CHARS = 320

# The same page named in full has a scheme, an optional www. and this host
# before the path and may end in a /: 338 characters at most
TELEGRAPH_HOST = "telegra.ph"
TELEGRAPH_LINK_MAX_CHARS = 340
# What stands before the path then, lower-cased
TELEGRAPH_PREFIXES = tuple(
    scheme + www + TELEGRAPH_HOST for scheme in ("https://", "http://") for www in ("www.", "")
)

# Regex for a body that is one address of a Telegraph page and nothing else,
# typed out and maybe never made a link
# \A(?:https?://)?(?:www\.)? : from the start: the scheme and www., or neither
# telegra\.ph/              : the host
# [^\s/?#]{1,300}/?\Z       : one path segment, to the end of the body
# Anchored at both ends, so a body that is anything else is left at once
TELEGRAPH_HOP_PATTERN = re.compile(
    r"\A(?:https?://)?(?:www\.)?telegra\.ph/[^\s/?#]{1,300}/?\Z", re.IGNORECASE
)

# Where a link to a Telegram channel, group, user or bot goes: one of these
# hosts, a name under .t.me, or the app's own scheme
TELEGRAM_HOSTS = frozenset(["t.me", "telegram.me", "telegram.dog"])
TELEGRAM_NAME_SUFFIX = ".t.me"
TELEGRAM_SCHEME = "tg:"
# What stands before the host of a link to the web, lower-cased. A link that
# starts with // takes the scheme of the page it is on
WEB_SCHEMES = ("https://", "http://", "//")
# An address on Telegram inside a longer one, lower-cased: the host and its
# slash, as a redirect carries it
TELEGRAM_ADDRESSES = tuple(sorted(host + "/" for host in TELEGRAM_HOSTS))

# How the source of a web page starts, lower-cased
SOURCE_STARTS = (
    "<!doctype",
    "<html",
    "<?xml",
    "<head",
    "<body",
    "<script",
    "<div",
    "<blockquote",
    "<iframe",
)
# No start is longer than this, so no more of a body is lower-cased to look
SOURCE_START_CHARS = max(len(start) for start in SOURCE_STARTS)
# Regex for one tag of markup, opening or closing
# <[A-Za-z/!]      : < and then a name, a / or a !, so "a < b" is not a tag
# [^<>\n]{0,200}>  : the rest of the tag on the same line, 200 characters at most
SOURCE_TAG_PATTERN = re.compile(r"<[A-Za-z/!][^<>\n]{0,200}>")
# This many tags make a body page source (57 long texts on the backup), and
# they are looked for in this much of it
SOURCE_MIN_TAGS = 10
SOURCE_SAMPLE_CHARS = 65536

# opaque_body: a body that is one encoded run of bytes that are not text.
# 363 pages on the backup of 23 November.
# The whole run, all its pieces together, is at least this long
OPAQUE_MIN_CHARS = 64
# An encoder wraps a long run into lines of 60, 64 or 76 characters, or the
# poster cuts it into chunks. Every piece but the last is at least this long,
# so a sentence is never a run cut into pieces
OPAQUE_MIN_PIECE = 60
# How much of the first piece is decoded: a multiple of 4, which is the
# number of base64 characters that make whole bytes
OPAQUE_SAMPLE_CHARS = 4096
# The same for base85, where 5 characters make whole bytes
BASE85_SAMPLE_CHARS = 4000
# Different characters the sample has to hold. A run of one letter decodes to
# bytes that are not text as well: without this floor 139 pages of filler
# are taken
OPAQUE_MIN_SYMBOLS = 24
# and for a hex run, whose alphabet has 16
OPAQUE_MIN_HEX_SYMBOLS = 12
# A token encoded twice: the run decodes to text, and that text is a run of
# at least this many characters. 44 in the reference script, which gives no
# reason for it
OPAQUE_MIN_INNER_CHARS = 44
# What redaction leaves where a secret was starts with this. A body that
# holds one is the leaked_credentials rules' business
HASHED_MARKER = "SECRET{"
# Regex for a piece of base64, whole, in the standard or the URL-safe alphabet
# One class and one repeat, then two = at most: one pass over any input
BASE64_PIECE_PATTERN = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
# Regex for a piece of hex, whole, in one case
HEX_PIECE_PATTERN = re.compile(r"[0-9a-f]+|[0-9A-F]+")
# Regex for a piece of base85, whole, in the alphabet of RFC 1924, which git
# and Python's b85encode use. It has no quote, comma, dot, colon, slash or
# square bracket, so JSON, a URL and most code are not in it
BASE85_PIECE_PATTERN = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+")


# The letters re.IGNORECASE takes for another letter and str.lower() does not
# turn into it. A pattern for "stealer" matches "ſtealer" with a long s, and
# "ſtealer".lower() is still "ſtealer": a gate that only lower-cased the
# page would skip a rule its pattern matched, and the poster chooses the
# letters. Capital sigma is here because lower() makes it ς at the end of a
# word and σ everywhere else.
FOLD = str.maketrans(
    {
        "\u0130": "i",  # İ, capital I with a dot
        "\u0131": "i",  # ı, small i without one
        "\u017f": "s",  # ſ, long s
        "\u1e9b": "\u1e61",  # ẛ to ṡ
        "\ufb05": "\ufb06",  # the two st ligatures
        "\u00b5": "\u03bc",  # micro sign to μ
        "\u0345": "\u03b9",  # the iota below a letter, to ι
        "\u1fbe": "\u03b9",
        "\u1fd3": "\u0390",  # ΐ, written two ways
        "\u1fe3": "\u03b0",  # ΰ, written two ways
        "\u03d0": "\u03b2",  # ϐ to β
        "\u03f5": "\u03b5",  # ϵ to ε
        "\u03d1": "\u03b8",  # ϑ to θ
        "\u03f0": "\u03ba",  # ϰ to κ
        "\u03d6": "\u03c0",  # ϖ to π
        "\u03f1": "\u03c1",  # ϱ to ρ
        "\u03c2": "\u03c3",  # ς to σ
        "\u03a3": "\u03c3",  # Σ to σ
        "\u03d5": "\u03c6",  # ϕ to φ
        "\u1c80": "\u0432",  # the old Cyrillic letter shapes, to в д о с т т ъ ѣ ꙋ
        "\u1c81": "\u0434",
        "\u1c82": "\u043e",
        "\u1c83": "\u0441",
        "\u1c84": "\u0442",
        "\u1c85": "\u0442",
        "\u1c86": "\u044a",
        "\u1c87": "\u0463",
        "\u1c88": "\ua64b",
    }
)

# Any one of the letters FOLD changes, to see whether a text has one at all
FOLD_PATTERN = re.compile("[" + "".join(chr(code) for code in FOLD) + "]")


def fold(s: str) -> str:
    """The lower-cased copy of a field that the gates are looked up in

    str.lower() and, before it, the few letters of FOLD. Two letters that a
    case-insensitive pattern takes for each other come out of here as the
    same letter, which lower() alone does not promise.

    Args:
        s (str): a field of the page, or a gate

    Returns:
        str: s folded; a gate is written already folded
    """
    if not s.isascii() and FOLD_PATTERN.search(s):
        s = s.translate(FOLD)
    return s.lower()


@dataclass(frozen=True)
class Rule:
    """A scoring rule in the rule table

    category is the category the weight counts towards. min_matches holds the
    rule back until it has matched that many times: a proxy list is three
    ip:port lines, not one.

    gate is one folded substring, or a tuple of them, and one of them has to
    be in the folded field (see fold) before the regex is run at all. It
    saves time and never changes a result, so a gate has to be text that the
    field holds wherever the rule can count a match: text in every match of
    the pattern, in every match its check lets through, or in what a
    look-ahead of the pattern asks for behind the match. A rule read from
    the table always has its gate as a tuple.

    beside names other rules, and the rule counts only on a page where one
    of them hit as well: a password behind a label is a sign of a download
    only beside a link to the file it opens. A hit with none of them beside
    it is dropped in apply_rules, so it is not stored either.
    """

    name: str
    weight: int
    where: str
    pattern: re.Pattern | None
    exists_for: str
    check: Callable[[str], bool] | None = None
    category: str = "resolver"
    min_matches: int = 1
    gate: str | tuple[str, ...] | None = None
    beside: tuple[str, ...] = ()

    def __post_init__(self):
        if self.gate is None:
            return
        gates = (self.gate,) if isinstance(self.gate, str) else tuple(self.gate)
        for gate in gates:
            if not gate or fold(gate) != gate:
                raise ValueError(f"{self.name}: gate {gate!r} is empty or not folded")
        # The class is frozen, so the tuple is put in place this way
        object.__setattr__(self, "gate", gates)


@dataclass(frozen=True)
class Hit:
    """A rule that fired on a page

    evidence is the first string the rule matched. matches is how many
    strings on the page it matched in all. The score counts a rule once
    however often it matched; matches is recorded, not scored.
    """

    rule: Rule
    evidence: str
    matches: int = 1


def is_public_ip(s: str) -> bool:
    """Function to check if a string that look like an IP is a publicly routable IP"""
    try:
        address = ipaddress.ip_address(s)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast


def is_pointer(s: str) -> bool:
    """Function to check if a whole string is a pointer to a server

    A pointer is a public IP, a hostname with a known TLD, or an http(s) URL
    to one of those. A port may follow the host. Nothing may be left over:
    "s3.redarodas.com" is a pointer, "go to s3.redarodas.com" is not.
    """
    if re.search(r"\s", s):
        return False
    if s.lower().startswith(("http://", "https://")):
        try:
            host = urlsplit(s).hostname or ""
        except ValueError:
            return False
    else:
        host = PORT_PATTERN.sub("", s)
    return is_public_ip(host) or HOST_PATTERN.fullmatch(host) is not None


def decodes_to_printable(s: str) -> bool:
    """Function to check if a base64 string decodes to valid ascii"""
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) > 0 and all(32 <= byte < 127 for byte in raw)


@functools.lru_cache(maxsize=4096)
def decodes_to_pointer(s: str) -> bool:
    """Function to check if a token decodes to a whole pointer

    A padded token is tried with every decoder. An unpadded one looks like
    any long word, so it only gets plain base64.
    """
    if s.endswith("="):
        return len(decode_pointer(s, accept=is_pointer)) > 0
    return len(decode_base64_pointer(s, accept=is_pointer)) > 0


def _not_a_host_local_part(s: str) -> bool:
    local = s.split("@", 1)[0]
    return re.fullmatch(HOST, local, re.IGNORECASE) is None


def is_spoof(s: str) -> bool:
    """Function to check if a host@host match is a spoof and not an email address

    The right side of a spoof is where the link really goes, so it is never
    a mailbox provider. name.com@gmail.com is somebody's email address.
    """
    destination = s.rpartition("@")[2].lower()
    for provider in MAILBOX_PROVIDERS:
        if destination == provider or destination.endswith("." + provider):
            return False
    return True


def is_unlisted_decoy_spoof(s: str) -> bool:
    """Function to check if a spoof's decoy ends in a TLD outside the list

    Those are the ones userinfo_spoof cannot see. A decoy it can see is left
    to it, so one spoof is not scored by both rules.
    """
    return is_spoof(s) and _not_a_host_local_part(s)


def is_bare_pointer(s: str) -> bool:
    """Function to check if a whole string is a server address and nothing more

    A bare IP or hostname, with or without a port, or a URL that stops at
    its host. A URL with a path, a query or a fragment points at a page, an
    image or a file, not at a server: https://pin.it/abc is a link to share.
    """
    if not is_pointer(s):
        return False
    if s.lower().startswith(("http://", "https://")):
        # is_pointer already turned away a URL that urlsplit cannot read
        parts = urlsplit(s)
        return parts.path in ("", "/") and not parts.query and not parts.fragment
    return True


def is_autologin_link(url: str) -> bool:
    """Function to check if a URL logs the reader in as someone else

    It does when it has an autologin word in it, or a login parameter whose
    value redaction hashed.
    """
    lowered = url.lower()
    if any(word in lowered for word in AUTOLOGIN_WORDS):
        return True
    return HASHED_LOGIN_PARAM_PATTERN.search(url) is not None


def has_token_in_path(url: str) -> bool:
    """Function to check if a URL has a hashed token as a segment of its path

    The path is what comes after the host and before any ? or #. The host
    part is left out so the hashed credentials of scheme://SECRET{...}@host
    are not taken for a path segment.
    """
    rest = url.partition("://")[2]
    # The query and the fragment are cut off first: in https://site?next=/x
    # the slash is in the query, and the URL has no path at all
    rest = rest.partition("?")[0].partition("#")[0]
    path = rest.partition("/")[2]
    return ("/" + path).find(PATH_TOKEN) != -1


def _path_ends_with(url: str, extensions: tuple[str, ...]) -> bool:
    try:
        path = urlsplit(url.rstrip(URL_TRAILING)).path
    except ValueError:
        return False
    return path.lower().endswith(extensions)


def is_executable_link(url: str) -> bool:
    """Function to check if a URL's path ends in an executable's extension

    The path, not the URL: https://www.msi.com/laptop and a hostname with a
    label like iso or lnk are links to ordinary pages.
    """
    return _path_ends_with(url, EXECUTABLE_EXTENSIONS)


def is_archive_link(url: str) -> bool:
    """Function to check if a URL's path ends in an archive's extension"""
    return _path_ends_with(url, ARCHIVE_EXTENSIONS)


def names_a_server(s: str) -> bool:
    """Function to check if a Telegram proxy link carries the server it connects to"""
    return PROXY_SERVER in s.lower()


def is_password_input(s: str) -> bool:
    """Function to check if an <input> tag is a password field"""
    return PASSWORD_TYPE_PATTERN.search(s) is not None


def counted_secret(s: str) -> bool:
    """Function to check if a hashed secret counts towards a page of leaked accounts

    The bare login:password pattern in redact.py also hashes ordinary
    word:word text, like the Size:400MB of a movie-link page. So a secret
    right behind a word and a colon is only counted when the word is a
    password label. An email:password line is left to combo_lines.
    """
    login, colon, _secret = s.partition(":SECRET{")
    if not colon:
        return True
    return login.lower().endswith(SECRET_LABELS)


def has_public_ip(s: str) -> bool:
    """Function to check if a string holds a publicly routable IP anywhere in it"""
    return any(is_public_ip(match.group(0)) for match in IP_PATTERN.finditer(s))


def is_public_ip_port(s: str) -> bool:
    """Function to check if the address of an ip:port pair is publicly routable"""
    return is_public_ip(s.rpartition(":")[0])


def decodes_to_text(s: str) -> bool:
    """Function to check if a token decodes to printable text

    Tried with base64, hex and base32. An ordinary word almost never passes:
    every decoded byte has to be printable ASCII.
    """
    for _name, decoder in BYTE_DECODERS:
        raw = decoder(s)
        if raw is not None and as_text(raw) is not None:
            return True
    return False


def is_page_link(href: str) -> bool:
    """Function to check if a link is a relative link to another Telegraph page

    Args:
        href (str): one href of the page, as the poster wrote it

    Returns:
        bool: True for a path like /Some-Title-03-14-2 and nothing more
    """
    return len(href) <= PAGE_LINK_MAX_CHARS and PAGE_LINK_PATTERN.fullmatch(href) is not None


def is_telegraph_link(href: str) -> bool:
    """Function to check if a link goes to another Telegraph page, however it is written

    The relative path is_page_link takes, or the same path behind http:// or
    https://, an optional www. and telegra.ph. A / at the end is allowed.

    Args:
        href (str): one href of the page

    Returns:
        bool: True if the link names a Telegraph page
    """
    if is_page_link(href):
        return True
    if len(href) > TELEGRAPH_LINK_MAX_CHARS:
        return False
    for prefix in TELEGRAPH_PREFIXES:
        if href[: len(prefix)].lower() == prefix:
            return is_page_link(href[len(prefix) :].rstrip("/"))
    return False


def is_telegram_link(href: str) -> bool:
    """Function to check if a link goes to Telegram: a channel, a group, a user or a bot

    The host decides, not the words: https://example.com/t.me/x and
    https://t.me.example.com/ go somewhere else. A link with no scheme, as
    t.me/x is often written, is read as a host and a path. No pattern is run
    over the link.

    Args:
        href (str): one href of the page

    Returns:
        bool: True for a link to t.me, telegram.me, telegram.dog, a name
            under .t.me, or one in the tg: scheme
    """
    lowered = href.strip().lower()
    if lowered.startswith(TELEGRAM_SCHEME):
        return True
    for scheme in WEB_SCHEMES:
        if lowered.startswith(scheme):
            lowered = lowered[len(scheme) :]
            break
    else:
        # Another scheme, or a path on Telegraph itself
        if "://" in lowered or lowered.startswith("/"):
            return False
    host = lowered
    # A browser reads a backslash as a slash, so it ends the host as well:
    # https://shop.example.com\.t.me/ goes to the shop
    for end in "/?#\\":
        host = host.partition(end)[0]
    host = host.removeprefix("www.")
    return host in TELEGRAM_HOSTS or host.endswith(TELEGRAM_NAME_SUFFIX)


def is_site_link(href: str) -> bool:
    """Function to check if a link is a path of some other site, copied with a page from it

    A page copied whole from a news site brings the site's own links with
    it: /news/7, /tags/politics. On Telegraph they lead nowhere. A path under
    /file/ is a picture Telegraph keeps, //host/path names another host, and
    a path like /Some-Title-03-14-2 is another Telegraph page, also with a
    place on that page, a query or a / behind it: /Some-Title-03-14-2#part-1
    is how a long page links to its own headings.

    Args:
        href (str): one href of the page

    Returns:
        bool: True for a link that starts with one / and is none of those
    """
    if not href.startswith("/") or href.startswith("//") or href.startswith(PICTURE_PATH):
        return False
    # The path alone, as is_telegraph_link reads the one behind the host
    path = href.partition("#")[0].partition("?")[0].rstrip("/")
    return not is_page_link(path)


def telegram_name(shown: str) -> str:
    """The name on Telegram that a link shows, when it shows one and nothing else

    A @handle, or an address on Telegram with a name behind the host, like
    t[.]me/somenews. The whitespace around it is not counted; any inside it
    makes it a sentence, and a sentence that mentions a name is not one. The
    site alone names nobody, and neither does the app's own scheme, tg:,
    which is not how an address is shown.

    Args:
        shown (str): the text of one link, from classify.page_anchors

    Returns:
        str: the name in small letters: a handle without its @, or what
            follows the host's slash of an address, up to a ? or a #. "" when
            the text is not one such name
    """
    # Split once: a second piece is all that has to be known of a long text
    words = shown.split(None, 1)
    if len(words) != 1:
        return ""
    word = words[0]
    if LINK_HANDLE_PATTERN.fullmatch(word):
        return word[1:].lower()
    address = word.lower()
    if address.startswith(TELEGRAM_SCHEME) or not is_telegram_link(address):
        return ""
    # What is_telegram_link read as the host is taken off the same way
    for scheme in WEB_SCHEMES:
        if address.startswith(scheme):
            address = address[len(scheme) :]
            break
    for end in "?#":
        address = address.partition(end)[0]
    # The site alone names nobody: something has to follow the host's slash
    return address.partition("/")[2].strip("/")


def is_misnamed_link(href: str, shown: str) -> bool:
    """Function to check if a link shows a name on Telegram and leads to some other place

    The reader is told one place and sent to another. Not when the target
    holds the name it shows, as a site that displays a channel does, and not
    when it carries an address on Telegram, as a redirect does: both send
    the reader where the words say.

    Args:
        href (str): one href of the page
        shown (str): the text of that link, from classify.page_anchors

    Returns:
        bool: True if the target carries a scheme and is not a Telegram
            link, the text is one name on Telegram (see telegram_name), and
            the target holds neither that name nor an address on Telegram
    """
    if "://" not in href or is_telegram_link(href):
        return False
    name = telegram_name(shown)
    if not name:
        return False
    target = href.lower()
    return name not in target and not any(address in target for address in TELEGRAM_ADDRESSES)


def link_host(url: str) -> str:
    """The site a link with a scheme goes to, lower-cased

    Args:
        url (str): one href of the page

    Returns:
        str: what stands between the // and the path, or "" when there is
            none or the link cannot be read
    """
    try:
        return urlsplit(url).netloc.lower()
    except ValueError:
        return ""


def goes_to_telegraph(url: str) -> bool:
    """Function to check if a link with a scheme goes to Telegraph, whatever it names there

    is_telegraph_link asks for a page's path. This asks only for the site,
    so a picture, a page with a query and the front page count as well.

    Args:
        url (str): one href of the page

    Returns:
        bool: True if the site is telegra.ph or a name under it
    """
    host = link_host(url)
    return host == TELEGRAPH_HOST or host.endswith("." + TELEGRAPH_HOST)


def numeric_query_values(url: str) -> int:
    """How many values in a link's query are a number and nothing else

    A redirect that pays for clicks carries its ids this way:
    https://track[.]example[.]com/?a=12&c=34&o=56 has three.

    Args:
        url (str): one href of the page

    Returns:
        int: the count; 0 for a link over STUB_MAX_URL_CHARS or one that
            cannot be read
    """
    if len(url) > STUB_MAX_URL_CHARS:
        return 0
    try:
        pairs = parse_qsl(urlsplit(url).query)
    except ValueError:
        return 0
    # isdigit alone also takes the digits of other scripts
    return sum(1 for _name, value in pairs if value.isascii() and value.isdigit())


def encoded_share(body: str) -> float:
    """The share of a body that sits in long unbroken ASCII runs

    Prose has spaces. A piece of ENCODED_RUN_CHARS or more with none in it
    is a key, a token or an encoded file.

    Args:
        body (str): the body text from body_of

    Returns:
        float: from 0.0 to 1.0; 0.0 for an empty body
    """
    if not body:
        return 0.0
    in_runs = sum(
        len(piece) for piece in body.split() if len(piece) >= ENCODED_RUN_CHARS and piece.isascii()
    )
    return in_runs / len(body)


def is_listing(body: str) -> bool:
    """Function to check if a body is a pasted listing: many lines, most of them short

    Search results, a table of addresses, a directory. A line is measured
    without the whitespace around it, and an empty line is not counted.

    Args:
        body (str): the body text from body_of

    Returns:
        bool: True for LISTING_MIN_LINES lines or more of which
            LISTING_SHORT_PERCENT in a hundred are under
            LISTING_SHORT_LINE_CHARS characters
    """
    lengths = [len(line.strip()) for line in body.split("\n")]
    lines = sum(1 for length in lengths if length > 0)
    short = sum(1 for length in lengths if 0 < length < LISTING_SHORT_LINE_CHARS)
    return lines >= LISTING_MIN_LINES and short * 100 >= LISTING_SHORT_PERCENT * lines


def is_page_source(body: str) -> bool:
    """Function to check if a body is the source of a web page and not its text

    Args:
        body (str): the body text from body_of

    Returns:
        bool: True if the body starts the way page source does, or holds
            SOURCE_MIN_TAGS tags in its first SOURCE_SAMPLE_CHARS characters
    """
    stripped = body.strip()
    if stripped[:SOURCE_START_CHARS].lower().startswith(SOURCE_STARTS):
        return True
    tags = SOURCE_TAG_PATTERN.finditer(stripped[:SOURCE_SAMPLE_CHARS])
    # No more of them are looked for than the count asks for
    return len(list(itertools.islice(tags, SOURCE_MIN_TAGS))) == SOURCE_MIN_TAGS


def is_account_sheet(body: str) -> bool:
    """Function to check if a body lists accounts: passwords behind labels, or hashed secrets

    Args:
        body (str): the body text from body_of

    Returns:
        bool: True if the body holds ACCOUNT_SHEET_MIN_LABELS password
            labels, or as many hashed secrets as some_secrets counts
    """
    lowered = fold(body)
    if any(gate in lowered for gate in PASSWORD_LABEL_GATE):
        labels = PASSWORD_LABEL_PATTERN.finditer(body)
        # No more of them are looked for than the count asks for
        if len(list(itertools.islice(labels, ACCOUNT_SHEET_MIN_LABELS))) == ACCOUNT_SHEET_MIN_LABELS:
            return True
    if HASHED_MARKER not in body:
        return False
    secrets = (m for m in HASHED_SECRET_PATTERN.finditer(body) if counted_secret(m.group(0)))
    return len(list(itertools.islice(secrets, SOME_SECRETS_MIN_MATCHES))) == SOME_SECRETS_MIN_MATCHES


def file_info_phrases(folded: str) -> int:
    """How many of FILE_INFO_PHRASES a text holds, each counted once however often it is there

    Args:
        folded (str): the page's text, folded by fold()

    Returns:
        int: from 0 to len(FILE_INFO_PHRASES)
    """
    return sum(1 for phrase in FILE_INFO_PHRASES if phrase in folded)


def recovery_phrase_words(body: str) -> int:
    """The length of the longest run of recovery-phrase words in a body

    A run is RECOVERY_MIN_WORDS or more words of the BIP-0039 list with
    nothing but whitespace between them, RECOVERY_MIN_DIFFERENT or more of
    them different. A word is compared as it stands: the list is in small
    letters, and so is what a wallet shows. A run in the list's own order is
    the published list and is passed over (RECOVERY_LIST_ORDER_PERCENT).
    Only the count leaves this function: a phrase is a secret, and no word of
    it is evidence.

    Args:
        body (str): the body text from body_of

    Returns:
        int: the number of words in the longest such run, 0 when there is none
    """
    longest = 0
    # The place in the list of each word of the run so far
    run: list[int] = []
    # The empty string ends the last run: it is no word of the list
    for word in itertools.chain(body.split(), ("",)):
        place = RECOVERY_WORDS.get(word)
        if place is not None:
            run.append(place)
            continue
        if len(run) >= RECOVERY_MIN_WORDS and len(run) > longest and len(set(run)) >= RECOVERY_MIN_DIFFERENT:
            # How many steps from one word to the next go up the list
            rising = sum(1 for earlier, later in zip(run, run[1:]) if earlier < later)
            if rising * 100 < RECOVERY_LIST_ORDER_PERCENT * (len(run) - 1):
                longest = len(run)
        run.clear()
    return longest


def reads_as_text(raw: bytes) -> bool:
    """Function to check if bytes are text: UTF-8 with no control byte but tab and the line ends

    The bytes may be the start of something longer, so a character cut off
    at the end does not count against them.
    """
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(raw, final=False)
    except UnicodeDecodeError:
        return False
    return not any((ord(c) < 32 and c not in "\t\n\r") or ord(c) == 127 for c in text)


def _decode_sample(piece: str) -> tuple[str, bytes | None]:
    """The encoding of a piece of hex or base64 and the bytes its start stands for

    Returns:
        tuple[str, bytes | None]: "hex" or "base64", and the bytes of the
            first OPAQUE_SAMPLE_CHARS characters, None if they do not decode
    """
    sample = piece[:OPAQUE_SAMPLE_CHARS]
    if HEX_PIECE_PATTERN.fullmatch(piece) and len(piece) % 2 == 0:
        return "hex", bytes.fromhex(sample)
    token = sample.rstrip("=").translate(URLSAFE_TO_STANDARD)
    if len(piece) > OPAQUE_SAMPLE_CHARS:
        # The sample stops mid-run: keep whole groups of four
        token = token[: len(token) - len(token) % 4]
    token += "=" * (-len(token) % 4)
    try:
        return "base64", base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return "base64", None


def _has_digit_and_both_cases(run: str) -> bool:
    """Whether a base64 run has a digit, a capital and a small letter in it

    Encoded bytes do: 64 characters of them lack a digit about once in
    50,000 runs. Letters typed with a flat hand and a long camel-case name
    are in the base64 alphabet too, decode to bytes that are not text, and
    have no digit or only one case. None of the 140 base64 bodies the rule
    takes on the backup of 23 November fails this.
    """
    return (
        any(ch.isdigit() for ch in run)
        and any(ch.isupper() for ch in run)
        and any(ch.islower() for ch in run)
    )


def _decode_base85_sample(piece: str) -> bytes | None:
    """The bytes the first BASE85_SAMPLE_CHARS characters of a base85 piece stand for"""
    sample = piece[:BASE85_SAMPLE_CHARS]
    if len(piece) > BASE85_SAMPLE_CHARS:
        sample = sample[: len(sample) - len(sample) % 5]
    try:
        return base64.b85decode(sample)
    except ValueError:
        return None


def opaque_encoding(body: str) -> str | None:
    """The encoding of a body that is one encoded run of bytes that are not text

    The stripped body is ASCII, holds no hashed secret, and is one run in
    one alphabet (hex, base64 or base85), or such a run wrapped into pieces
    of OPAQUE_MIN_PIECE or more. The start of it decodes to bytes that are
    not text, or to text that is itself one base64 run of such bytes: a
    token encoded twice. An inner run of hex is not taken: it has 16
    different characters at most and OPAQUE_MIN_SYMBOLS are asked of it. An
    encoded sentence, a run of one letter and a long word are none of this.
    encoded_body is the rule for a token that decodes to text.

    Args:
        body (str): the body text from body_of

    Returns:
        str | None: "hex", "base64" or "base85", the encoding of the run as
            it stands on the page; None for any other body
    """
    stripped = body.strip()
    if len(stripped) < OPAQUE_MIN_CHARS or not stripped.isascii() or HASHED_MARKER in stripped:
        return None
    pieces = stripped.split()
    if len(pieces) > 1 and min(len(piece) for piece in pieces[:-1]) < OPAQUE_MIN_PIECE:
        return None
    if sum(len(piece) for piece in pieces) < OPAQUE_MIN_CHARS:
        return None
    first = pieces[0]
    if all(BASE64_PIECE_PATTERN.fullmatch(piece) for piece in pieces):
        encoding, raw = _decode_sample(first)
    elif all(BASE85_PIECE_PATTERN.fullmatch(piece) for piece in pieces):
        encoding, raw = "base85", _decode_base85_sample(first)
    else:
        return None
    if not raw:
        return None
    sample = first[:OPAQUE_SAMPLE_CHARS]
    needed = OPAQUE_MIN_HEX_SYMBOLS if encoding == "hex" else OPAQUE_MIN_SYMBOLS
    in_base64 = encoding == "base64"
    if reads_as_text(raw):
        # Text. It is still opaque when that text is one more encoded run
        inner = raw.decode("utf-8", "ignore").strip()
        if len(inner) < OPAQUE_MIN_INNER_CHARS or not inner.isascii():
            return None
        if BASE64_PIECE_PATTERN.fullmatch(inner) is None:
            return None
        _inner_encoding, inner_raw = _decode_sample(inner)
        if inner_raw is None or reads_as_text(inner_raw):
            return None
        sample = inner
        needed = OPAQUE_MIN_SYMBOLS
        in_base64 = True
    if in_base64 and not _has_digit_and_both_cases(sample):
        return None
    return encoding if len(set(sample)) >= needed else None


RULES: tuple[Rule, ...] = (
    # ----------------------------------------------------------------------
    # resolver: the known actor's shapes. These eleven rules and their
    # weights are the verdict reported since 14 November and do not change.
    # None of them has a gate, so that not even a gate can be what changed.
    # ----------------------------------------------------------------------
    Rule(
        "userinfo_spoof",
        5,
        "text",
        SPOOF_URL_PATTERN,
        "Matching the Gamaredon userinfo spoof pattern like onmedservice[.]com[.]ua@opportunizz[.]pro, where it is part of a URL: after a scheme or a ?, before a /, or as the whole title. An email address whose name ends like a domain, name[.]com@gmail[.]com, has the same shape and is none of those",
        check=is_spoof,
    ),
    Rule(
        "spoof_in_title",
        5,
        "title",
        TITLE_SPOOF_URL_PATTERN,
        "Matching userinfo spoof titles whose decoy site ends in a TLD outside the list, like primewire[.]ag@agfc[.]harper18[.]workers[.]dev, which userinfo_spoof misses",
        check=is_unlisted_decoy_spoof,
    ),
    Rule(
        "ip_in_title",
        4,
        "title",
        TITLE_IP_PATTERN,
        "Matching Gamaredon-like pages whose title opens with an IP, as the pointer title does. An address further into a title is a sentence about something else, like Patch 1[.]12[.]1[.]5",
        check=is_public_ip,
    ),
    Rule(
        "storage_key_marker",
        4,
        "text",
        STORAGE_KEY_PATTERN,
        "Matching Gamaredon-like pages that have the s3 storage key marker /!",
    ),
    Rule(
        "base64_in_title",
        2,
        "title",
        BASE64_PATTERN,
        "Matching Gamaredon-like pages which have base64 encodded patterns in the title.",
        check=decodes_to_printable,
    ),
    Rule(
        "encoded_pointer",
        3,
        "text",
        ENCODED_TOKEN_PATTERN,
        "Matching pages that hide a server address in a base64 token, padded or not, like czMucmVkYXJvZGFzLmNvbQ== for s3[.]redarodas[.]com",
        check=decodes_to_pointer,
    ),
    Rule(
        "api_sample_body",
        1,
        "description",
        API_SAMPLE_PATTERN,
        "Matches posts that use the default API example body",
    ),
    Rule(
        "ip_literal",
        1,
        "text",
        IP_PATTERN,
        "Matches pages that have IPs in the text",
        check=is_public_ip,
    ),
    Rule(
        "email_address",
        1,
        "text",
        EMAIL_PATTERN,
        "Matches pages with email addresses",
        check=_not_a_host_local_part,
    ),
    Rule(
        "telegram_link",
        -1,
        "text",
        TELEGRAM_PATTERN,
        "Matches pages that has telegram links in them, reduces their score.",
    ),
    Rule(
        "templated_body",
        -2,
        "computed",
        None,
        "Matches pages with spammed duplicate page bodies",
    ),
    # ----------------------------------------------------------------------
    # template_spam
    # ----------------------------------------------------------------------
    Rule(
        "template_spam",
        4,
        "computed",
        None,
        "Matches pages whose body is posted under three or more titles, the same fact as templated_body, so a title squatter's advert is counted once, as spam, whatever words it uses",
        category="template_spam",
    ),
    # ----------------------------------------------------------------------
    # pointer
    # ----------------------------------------------------------------------
    Rule(
        "bare_pointer_body",
        4,
        "body",
        BARE_BODY_PATTERN,
        "Matches pages whose whole body is one server address under 80 characters: a bare IP or host, with or without a port, or a URL with no path. The dead-drop shape, whoever posted it. A URL with a path is a link to a page or a file: of 311 single-URL bodies on the first night, 67 were a Telegram link and most others pointed at image and file hosts",
        check=is_bare_pointer,
        category="pointer",
    ),
    Rule(
        "ip_in_short_body",
        3,
        "body",
        SHORT_BODY_PATTERN,
        "Matches pages with a public IP in a body under 200 characters",
        check=has_public_ip,
        category="pointer",
    ),
    Rule(
        "tunnel_host",
        3,
        "page",
        TUNNEL_HOST_PATTERN,
        "Matches pages naming a host on a tunnel or dynamic-DNS service like trycloudflare[.]com, workers[.]dev, ngrok or duckdns[.]org",
        category="pointer",
        gate=TUNNEL_HOST_GATE,
    ),
    Rule(
        "encoded_body",
        3,
        "body",
        ENCODED_BODY_PATTERN,
        "Matches pages whose whole body is one token that base64, hex or base32 turns into printable text",
        check=decodes_to_text,
        category="pointer",
    ),
    Rule(
        "raw_paste_link",
        2,
        "page",
        RAW_PASTE_PATTERN,
        "Matches pages linking to raw paste or raw repository content, which a script reads and a person does not",
        category="pointer",
        gate=RAW_PASTE_GATE,
    ),
    Rule(
        "api_sample_page",
        1,
        "description",
        API_SAMPLE_PATTERN,
        "Matches posts that use the default API example body, so the page was made by a script",
        category="pointer",
    ),
    Rule(
        "tracking_url_body",
        -3,
        "body",
        TRACKING_URL_BODY_PATTERN,
        "Matches pages whose body is one URL with a token in its query. Most single-address bodies are dating-site login links, which are leaked sessions and not dead drops",
        category="pointer",
        gate="://",
    ),
    # ----------------------------------------------------------------------
    # encoded_blob
    # ----------------------------------------------------------------------
    Rule(
        "opaque_body",
        4,
        "computed",
        None,
        "Matches pages whose whole body is one run of hex, base64 or base85, 64 characters or more, in one piece or wrapped into lines, that decodes to bytes which are not text. What the bytes are is not known. A run that decodes to text is encoded_body's, and a run of one letter is filler",
        category="encoded_blob",
    ),
    # ----------------------------------------------------------------------
    # leaked_credentials
    # ----------------------------------------------------------------------
    Rule(
        "combo_lines",
        4,
        "body",
        COMBO_LINE_PATTERN,
        "Matches combo lists: three or more email:password lines, the passwords hashed at ingest",
        category="leaked_credentials",
        min_matches=3,
        gate=":secret{",
    ),
    Rule(
        "many_secrets",
        4,
        "body",
        HASHED_SECRET_PATTERN,
        "Matches pages where redaction hashed ten or more secrets. Proxy user ids are not counted, and neither is a secret behind a bare word and a colon, which is how a movie-link page's Size:400MB is hashed, nor a hashed id that is a segment of a link's path, which token_in_path counts",
        check=counted_secret,
        category="leaked_credentials",
        min_matches=10,
        gate="secret{",
    ),
    Rule(
        "some_secrets",
        2,
        "body",
        HASHED_SECRET_PATTERN,
        "Matches pages where redaction hashed three or more secrets, counted the same way as many_secrets",
        check=counted_secret,
        category="leaked_credentials",
        min_matches=SOME_SECRETS_MIN_MATCHES,
        gate="secret{",
    ),
    Rule(
        "telegram_session",
        4,
        "page",
        re.compile("WARNING_BANNER"),
        "Matches Telegram session exports, which start with WARNING_BANNER",
        category="leaked_credentials",
        gate="warning_banner",
    ),
    Rule(
        "session_token_json",
        4,
        "page",
        SESSION_TOKEN_JSON_PATTERN,
        'Matches pages with a session or API token as a JSON value: "access_token", "session_token", "refresh_token" or "id_token", with or without the underscore, over a value that redaction hashed or a JWT left in clear. An exported login that telegram_session does not know',
        category="leaked_credentials",
        gate=SESSION_TOKEN_GATE,
    ),
    Rule(
        "psn_password_label",
        2,
        "page",
        PSN_PASSWORD_LABEL_PATTERN,
        "Matches pages with the label a resold game account's hand-over card puts before the account's password, Пароль от PSN аккаунта, and a : or = behind it. Two points: one label is no label, and two of the card's three are. Counted, never excerpted: the value is not in the match",
        category="leaked_credentials",
        gate="пароль от psn аккаунта",
    ),
    Rule(
        "authenticator_code_label",
        2,
        "page",
        AUTHENTICATOR_CODE_LABEL_PATTERN,
        "Matches pages with the label the same card puts before the authenticator's key, Код Authentificator as the card spells it or Код Authenticator, and a : or = behind it. Whoever holds the key makes the account's login codes. Counted, never excerpted",
        category="leaked_credentials",
        gate=("код authentificator", "код authenticator"),
    ),
    Rule(
        "backup_codes_label",
        2,
        "page",
        BACKUP_CODES_LABEL_PATTERN,
        "Matches pages with the label the same card puts before the account's backup codes, Резервные коды, and a : or = behind it. Each code logs in once without the authenticator. Counted, never excerpted",
        category="leaked_credentials",
        gate="резервные коды",
    ),
    Rule(
        "telegram_api_pair",
        4,
        "page",
        TELEGRAM_API_PAIR_PATTERN,
        "Matches pages carrying a Telegram api_id with its api_hash",
        category="leaked_credentials",
        gate="api_hash",
    ),
    Rule(
        "autologin_link",
        4,
        "page",
        URL_TOKEN_PATTERN,
        "Matches links that log the reader in as someone else: an autologin path, or a login parameter whose value redaction hashed",
        check=is_autologin_link,
        category="leaked_credentials",
        gate=(*AUTOLOGIN_WORDS, fold(HASHED_LOGIN_VALUE)),
    ),
    Rule(
        "token_in_path",
        2,
        "page",
        URL_TOKEN_PATTERN,
        "Matches links with a hashed token as a path segment, which is where some dating login links carry it. Weak, because a numeric id that passes the Luhn check is hashed as a card number and looks the same: 11 of 28 on the first night",
        check=has_token_in_path,
        category="leaked_credentials",
        gate=fold(PATH_TOKEN),
    ),
    Rule(
        "recovery_phrase",
        4,
        "computed",
        None,
        "Matches pages that hold a wallet's recovery phrase: 12 or more words of the BIP-0039 English list in a row, 10 or more of them different. Whoever holds the words holds the wallet. Not a run in the list's own order, nine steps in ten going up it, which is the published list. Counted, never excerpted: the evidence is the number of words",
        category="leaked_credentials",
    ),
    # ----------------------------------------------------------------------
    # proxy_list
    # ----------------------------------------------------------------------
    Rule(
        "proxy_uri",
        4,
        "page",
        PROXY_URI_PATTERN,
        "Matches proxy and VPN links: vless://, vmess://, ss://, trojan://, socks5:// and the like",
        category="proxy_list",
        gate=PROXY_URI_GATE,
    ),
    Rule(
        "ip_port_list",
        4,
        "body",
        IP_PORT_PATTERN,
        "Matches proxy tables: three or more public ip:port pairs",
        check=is_public_ip_port,
        category="proxy_list",
        min_matches=3,
        gate=":",
    ),
    Rule(
        "telegram_proxy_link",
        4,
        "page",
        TELEGRAM_PROXY_PATTERN,
        "Matches Telegram proxy links, t[.]me/proxy? and tg://proxy",
        check=names_a_server,
        category="proxy_list",
        gate=PROXY_SERVER,
    ),
    Rule(
        "proxy_config_keys",
        2,
        "body",
        PROXY_CONFIG_KEY_PATTERN,
        'Matches proxy client configs: two or more of "server", "port" and "address" as JSON keys',
        category="proxy_list",
        min_matches=2,
        gate='"',
    ),
    Rule(
        "single_ip_port",
        1,
        "page",
        IP_PORT_PATTERN,
        "Matches pages with at least one public ip:port pair",
        check=is_public_ip_port,
        category="proxy_list",
        gate=":",
    ),
    # ----------------------------------------------------------------------
    # malware_delivery
    # ----------------------------------------------------------------------
    Rule(
        "executable_link",
        4,
        "page",
        URL_TOKEN_PATTERN,
        "Matches links straight to something that runs: a URL whose path ends in .exe, .apk, .msi, .scr, .ps1, .lnk, .hta or .iso",
        check=is_executable_link,
        category="malware_delivery",
        gate=EXECUTABLE_EXTENSIONS,
    ),
    Rule(
        "run_command",
        3,
        "page",
        RUN_COMMAND_PATTERN,
        "Matches download-and-run commands: powershell, mshta, certutil, curl, wget and the like",
        category="malware_delivery",
        gate=RUN_COMMAND_GATE,
    ),
    Rule(
        "password_label",
        3,
        "page",
        PASSWORD_LABEL_PATTERN,
        "Matches pages that give a password behind a label, like Password: or пароль -, in English, Russian, Spanish, Portuguese or French, beside a link to a file: a file host, an archive or something that runs. The password opens the file, so without such a link the rule does not count; a command to run and a password are a guide or an install log (9 pages on the backup of 23 November, and neither of the 2 that were read offered a download). A hyphen between the word and a letter, as in pass-through, is not a label",
        category="malware_delivery",
        gate=PASSWORD_LABEL_GATE,
        beside=("file_host_link", "archive_link", "executable_link"),
    ),
    Rule(
        "archive_link",
        2,
        "page",
        URL_TOKEN_PATTERN,
        "Matches links to an archive: a URL whose path ends in .zip, .rar or .7z",
        check=is_archive_link,
        category="malware_delivery",
        gate=ARCHIVE_EXTENSIONS,
    ),
    Rule(
        "file_host_link",
        1,
        "page",
        FILE_HOST_PATTERN,
        "Matches links to a file host like mega[.]nz, mediafire or a GitHub release download",
        category="malware_delivery",
        gate=FILE_HOST_GATE,
    ),
    # ----------------------------------------------------------------------
    # fraud_market
    # ----------------------------------------------------------------------
    Rule(
        "onion_address",
        3,
        "page",
        ONION_PATTERN,
        "Matches pages naming a Tor hidden service, a darknet market mirror mostly",
        category="fraud_market",
        gate=".onion",
    ),
    Rule(
        "card_terms",
        3,
        "page",
        CARD_TERMS_PATTERN,
        "Matches carding adverts: cvv, fullz, carding",
        category="fraud_market",
        gate=CARD_TERMS_GATE,
    ),
    Rule(
        "stealer_terms",
        2,
        "page",
        STEALER_TERMS_PATTERN,
        "Matches stealer-log adverts: stealer, redline, lumma, vidar. Most pages with these words are templated adverts, which template_spam counts first",
        category="fraud_market",
        gate=STEALER_TERMS_GATE,
    ),
    # ----------------------------------------------------------------------
    # crypto_lure
    # ----------------------------------------------------------------------
    Rule(
        "drainer_terms",
        3,
        "page",
        DRAINER_TERMS_PATTERN,
        "Matches airdrop, claim and drainer lures: airdrop, seed phrase, wallet connect, drainer",
        category="crypto_lure",
        gate=DRAINER_TERMS_GATE,
    ),
    # 105 pages on the backup of 23 November, 60 of them newly crypto_lure
    Rule(
        "drainer_terms_repeated",
        1,
        "body",
        DRAINER_TERMS_PATTERN,
        "Matches pages whose body uses the words of drainer_terms three times or more. One point, which with drainer_terms makes a label of a lure that shows no wallet address",
        category="crypto_lure",
        min_matches=3,
        gate=DRAINER_TERMS_GATE,
    ),
    Rule(
        "wallet_address",
        2,
        "page",
        WALLET_ADDRESS_PATTERN,
        "Matches pages listing an Ethereum, Tron or Bitcoin address to pay",
        category="crypto_lure",
    ),
    # ----------------------------------------------------------------------
    # phishing
    # ----------------------------------------------------------------------
    Rule(
        "login_form_source",
        4,
        "page",
        INPUT_TAG_PATTERN,
        "Matches pages whose body is the HTML source of a login form, an input of type password",
        check=is_password_input,
        category="phishing",
        gate="<input",
    ),
    Rule(
        "free_host_link",
        2,
        "page",
        FREE_HOST_PATTERN,
        "Matches links to a free hosting service like pages[.]dev, web[.]app, netlify[.]app or github[.]io, where credential-collection pages are put up",
        category="phishing",
        gate=FREE_HOST_GATE,
    ),
    Rule(
        "shortener_link",
        1,
        "page",
        SHORTENER_PATTERN,
        "Matches links through a URL shortener, which hide where they lead",
        category="phishing",
        gate=SHORTENER_GATE,
    ),
    # 8,021 pages on the backup of 23 November, 8,005 of them under one title.
    # 7,923 have a free host behind that very link and are phishing by the
    # two rules together; the other 98 get no label from this one. 205 more
    # show a name over a link that holds the same name (129) or carries an
    # address on Telegram (76), and are not counted (is_misnamed_link)
    Rule(
        "handle_over_outside_link",
        2,
        "computed",
        None,
        "Matches pages with a link that shows a name on Telegram, a @handle or a t[.]me/ address and nothing else, and leads to another site: the target carries a scheme, is not a Telegram link, and holds neither the name shown nor an address on Telegram, as a redirect to it would. The reader is told one place and sent to another. Two points: it is a label only with another sign of phishing, such as free_host_link, anywhere on the page",
        category="phishing",
    ),
    # ----------------------------------------------------------------------
    # doxx: one rule per identity field, so two different fields make a label
    # ----------------------------------------------------------------------
    Rule(
        "identity_passport",
        2,
        "page",
        PASSPORT_FIELD_PATTERN,
        "Matches pages with a passport field and a value behind it: two digits within 30 characters on the same line. Counted, never excerpted",
        category="doxx",
        gate="паспорт",
    ),
    Rule(
        "identity_registration",
        2,
        "page",
        REGISTRATION_FIELD_PATTERN,
        "Matches pages with a registered-address field. Counted, never excerpted",
        category="doxx",
        gate="прописк",
    ),
    Rule(
        "identity_birth_date",
        2,
        "page",
        BIRTH_DATE_FIELD_PATTERN,
        "Matches pages with a date-of-birth field and a day or a month behind it. Counted, never excerpted",
        category="doxx",
        gate="дата рождения",
    ),
    Rule(
        "identity_address",
        2,
        "page",
        ADDRESS_FIELD_PATTERN,
        "Matches pages with a home-address field. Counted, never excerpted",
        category="doxx",
        gate="адрес проживания",
    ),
    Rule(
        "identity_email",
        2,
        "page",
        EMAIL_FIELD_PATTERN,
        "Matches pages with an email field and an address behind it, like E-mail: or почта: with six characters of punctuation and space at most before name@host, after a hyphen if one stands first: a line of a resume or of a form about a person. An address with no field name is on any contact page and is not counted, and neither is one whose own name starts with the word, like email.support@. Counted, never excerpted",
        category="doxx",
        gate="@",
    ),
    # ----------------------------------------------------------------------
    # telegram_funnel
    # ----------------------------------------------------------------------
    Rule(
        "telegram_invite",
        2,
        "page",
        TELEGRAM_INVITE_PATTERN,
        "Matches adverts that lead to a private Telegram channel through an invite link",
        category="telegram_funnel",
        gate="t.me/",
    ),
    Rule(
        "telegram_bot_link",
        2,
        "page",
        TELEGRAM_BOT_PATTERN,
        "Matches adverts that lead to a Telegram bot",
        category="telegram_funnel",
        gate="t.me/",
    ),
    Rule(
        "telegram_handle",
        1,
        "page",
        TELEGRAM_HANDLE_PATTERN,
        "Matches pages that name a Telegram @handle",
        category="telegram_funnel",
        gate="@",
    ),
    Rule(
        "adult_ad_terms",
        1,
        "page",
        ADULT_AD_TERMS_PATTERN,
        "Matches the vocabulary of the sliv and VIP-bot adverts",
        category="telegram_funnel",
        gate=ADULT_AD_TERMS_GATE,
    ),
    Rule(
        "telegram_only_links",
        2,
        "computed",
        None,
        "Matches pages of 1,000 characters or less whose every link goes to Telegram: t[.]me, telegram[.]me, telegram[.]dog or tg:. It reads the address behind the words, so it sees an advert whose text names no channel. Two points: with an invite or a bot link it is a label, and a page that shares one plain channel link is not",
        category="telegram_funnel",
    ),
    # ----------------------------------------------------------------------
    # telegraph_funnel: a page that leads on to other Telegraph pages
    # ----------------------------------------------------------------------
    Rule(
        "telegraph_link_chain",
        4,
        "computed",
        None,
        "Matches pages with ten or more links to other Telegraph pages, like /Some-Title-03-14-2, that are at least half of all their links: one page of a chain that hands the reader on. Judged by the link targets alone",
        category="telegraph_funnel",
    ),
    Rule(
        "telegraph_hop",
        4,
        "computed",
        None,
        "Matches pages that are one step to another Telegraph page: one to nine links, every one to a Telegraph page, over a body of 200 characters or less, or a body that is one telegra[.]ph address and nothing else",
        category="telegraph_funnel",
    ),
    # ----------------------------------------------------------------------
    # seo_spam
    # ----------------------------------------------------------------------
    Rule(
        "movie_link_terms",
        4,
        "page",
        MOVIE_LINK_TERMS_PATTERN,
        "Matches movie-link spam, which points at mdisk and terabox",
        category="seo_spam",
        gate=("mdisk", "terabox"),
    ),
    Rule(
        "casino_terms",
        3,
        "page",
        CASINO_TERMS_PATTERN,
        "Matches casino and betting spam by brand name",
        category="seo_spam",
        gate=CASINO_TERMS_GATE,
    ),
    Rule(
        "price_list",
        4,
        "body",
        PRICE_PATTERN,
        "Matches pages whose body holds ten or more prices in dollars, like $12.99: a shop's listing put up for search engines",
        category="seo_spam",
        min_matches=PRICE_LIST_MIN_PRICES,
        gate="$",
    ),
    Rule(
        "price_list_repeated_link",
        4,
        "computed",
        None,
        "Matches pages with five or more such prices and one link out that is there five times or more: the same listing cut short, with the shop's address behind every product",
        category="seo_spam",
    ),
    Rule(
        "link_farm",
        4,
        "computed",
        None,
        "Matches pages with 40 or more different links out to 10 or more sites: ebook and download dumps. Not when half of the links or more sit in list items, which is how a reference list is written",
        category="seo_spam",
    ),
    Rule(
        "link_list_body",
        4,
        "computed",
        None,
        "Matches pages whose body is nothing but links: 20 or more different links out, on any number of sites, their addresses 70% of the body or more, and under half of them in list items",
        category="seo_spam",
    ),
    Rule(
        "affiliate_stub",
        4,
        "computed",
        None,
        "Matches pages with a body under 20 characters over one link out whose query carries three or more plain numbers, like https://track[.]example[.]com/?a=12&c=34&o=56: a redirect that counts clicks, which empty_body alone would call a placeholder",
        category="seo_spam",
    ),
    Rule(
        "download_block",
        4,
        "computed",
        None,
        "Matches pages whose text holds two or more of six fixed phrases of one download-page template: that the file was checked, its place in a rating, the link to the download, how often it was downloaded, information about the file, and download here. Different phrases are counted, not one phrase twice. An advert for the download, whatever text stands around it",
        category="seo_spam",
    ),
    # ----------------------------------------------------------------------
    # placeholder
    # ----------------------------------------------------------------------
    Rule(
        "empty_body",
        4,
        "computed",
        None,
        "Matches pages whose body is empty or under 20 characters",
        category="placeholder",
    ),
    # ----------------------------------------------------------------------
    # prose
    # ----------------------------------------------------------------------
    Rule(
        "long_text_no_link",
        4,
        "computed",
        None,
        "Matches pages with over 750 characters of text and no link out: stories, essays, news reposts. A picture is not a link and neither is a relative link to another Telegraph page, like /Some-Title-03-14-2, which is how a chapter names the next. Not an encoded body (half of it or more in unbroken runs of 200 characters), not a pasted listing (50 lines or more, four in five under 30 characters), not the source of a web page, and not a page that copied_site_links takes, which is an article",
        category="prose",
    ),
    # ----------------------------------------------------------------------
    # article: long text that carries links. Prose has none (decided 6 December)
    # ----------------------------------------------------------------------
    Rule(
        "long_text_few_links",
        4,
        "computed",
        None,
        "Matches pages with over 800 characters of text and a few links out: at least one, and 750 characters of text or more to each. A link typed into the text counts like one behind a word. A picture does not, and neither does a link with no scheme, like /news/7 or /Some-Title-03-14-2, which stays on Telegraph; a link to Telegraph written out with its host counts like any other. Not when a link goes to Telegram, by its host or by t[.]me/ in the text, and not what long_text_no_link refuses either: an encoded body, a pasted listing, the source of a web page, a sheet of accounts, or three or more links to other Telegraph pages, however they are written",
        category="article",
    ),
    Rule(
        "feed_footer",
        4,
        "computed",
        None,
        "Matches cards an RSS-to-Telegraph bot posted: the bot's footer line, Generated by RSStT, in the text, and five different links out at most: the bot's own project and the source are two. Such a card is a piece of an article with a link to its source, however short it is",
        category="article",
    ),
    Rule(
        "copied_site_links",
        4,
        "computed",
        None,
        "Matches pages with five or more links that are paths of another site, like /news/7: a page copied whole from a site, whose own links lead nowhere on Telegraph. A picture under /file/, a link that names a host and a link to another Telegraph page or to a heading on one, like /Some-Title-03-14-2#part-1, are not such paths",
        category="article",
    ),
)


def body_of(title: str | None, description: str | None, text: str | None) -> str:
    """The page body: snapshots.text without its title and description lines

    page_text builds text as title, description and body joined by newlines,
    so the body is whatever follows that prefix.

    Args:
        title (str | None): snapshots.title
        description (str | None): snapshots.description
        text (str | None): snapshots.text

    Returns:
        str: the body text, or all of text if it does not start with the prefix
    """
    text = text or ""
    prefix = f"{title or ''}\n{description or ''}\n"
    if text.startswith(prefix):
        return text[len(prefix) :]
    return text


def apply_rules(
    title: str | None,
    description: str | None,
    text: str | None,
    rules=RULES,
    links=(),
) -> list[Hit]:
    """Run every pattern rule once over a page and return the hits

    A rule reads one field. body is the text without its title and
    description lines and without the whitespace around it, so a rule
    anchored with \\A and \\Z is a rule about the whole body. The description
    repeats the start of the body, so a rule that counts its matches reads
    body and does not count the same line twice. page is the text with the
    page's link targets after it, one to a line: the address behind
    "Download here" is not in the text. The category rules about links read
    page. The resolver rules read text, as they always have.

    Args:
        title (str | None): snapshots.title
        description (str | None): snapshots.description
        text (str | None): snapshots.text, the title, description and body joined
        rules (optional): the rules to apply. Defaults to RULES.
        links (optional): the page's link targets that its text does not
            already show, from classify.link_targets. Defaults to none.

    Returns:
        list[Hit]: at most one Hit per rule, in table order, each carrying
            its first match as evidence and the number of matches
    """
    fields = {
        "title": title or "",
        "description": description or "",
        "text": text or "",
        "body": body_of(title, description, text).strip(),
    }
    fields["page"] = "\n".join([fields["text"], *links])
    # Folded copies for the gates, made only for the fields a gate reads
    folded = {}
    hits = []
    for rule in rules:
        if rule.pattern is None:
            continue
        field = fields[rule.where]
        if rule.gate is not None:
            if rule.where not in folded:
                folded[rule.where] = fold(field)
            lowered = folded[rule.where]
            if not any(gate in lowered for gate in rule.gate):
                continue
        evidence = None
        matches = 0
        for match in rule.pattern.finditer(field):
            candidate = match.group(0)
            if rule.check is None or rule.check(candidate):
                if evidence is None:
                    evidence = candidate
                matches += 1
        if evidence is not None and matches >= rule.min_matches:
            hits.append(Hit(rule, evidence, matches))
    # A rule with beside counts only next to one of the rules it names. The
    # names are taken before anything is dropped, so the order of the table
    # does not matter
    fired = {hit.rule.name for hit in hits}
    return [hit for hit in hits if not hit.rule.beside or fired.intersection(hit.rule.beside)]


def category_scores(hits: list[Hit]) -> dict[str, int]:
    """The sum of the weights of the rules that fired, per category

    Args:
        hits (list[Hit]): the hits for one page

    Returns:
        dict[str, int]: one entry per category that has a hit, in CATEGORIES
            order. A category whose weights cancel out is there with a 0.
    """
    totals = {}
    for hit in hits:
        category = hit.rule.category
        totals[category] = totals.get(category, 0) + hit.rule.weight
    return {
        category: totals[category] for category in CATEGORIES if category in totals
    }


def labels_for(scores: dict[str, int], threshold: int = THRESHOLD) -> list[str]:
    """The categories a page is labelled with

    Args:
        scores (dict[str, int]): the page's score per category, from category_scores
        threshold (int, optional): a category is a label at this score or
            above. Defaults to THRESHOLD.

    Returns:
        list[str]: the labels in CATEGORIES order, empty for an unlabelled page
    """
    return [
        category
        for category in CATEGORIES
        if scores.get(category, 0) >= threshold
    ]


def primary_label(labels: list[str]) -> str | None:
    """The one label a page is counted under when each page is counted once

    Args:
        labels (list[str]): the page's labels, in any order

    Returns:
        str | None: the label that comes first in CATEGORIES, or None for an
            unlabelled page
    """
    for category in CATEGORIES:
        if category in labels:
            return category
    return None


def score(hits: list[Hit]) -> int:
    """The resolver score: the sum of the weights of the resolver rules that fired

    Rules in the other categories do not count here, so this number means
    what it meant before the categories existed.
    """
    return category_scores(hits).get("resolver", 0)


def _pattern_cell(rule: Rule) -> str:
    """The Pattern column: the regex, or a name when it is too long to read"""
    if rule.pattern is None:
        return "computed"
    source = rule.pattern.pattern
    if len(source) > 60:
        source = source.replace(TLD, "TLD")
    cell = "`" + source.replace("|", "\\|") + "`"
    if rule.min_matches > 1:
        cell += f" at least {rule.min_matches} times"
    return cell


def render_table(rules=RULES) -> str:
    """The rule table as Markdown, one line per rule"""
    lines = [
        "| Rule | Weight | Where | Pattern | Exists for: |",
        "|---|---|---|---|---|",
    ]
    for rule in rules:
        pattern = _pattern_cell(rule)
        check = f" + `{rule.check.__name__}`" if rule.check is not None else ""
        if rule.beside:
            check += " beside " + " or ".join(f"`{name}`" for name in rule.beside)
        lines.append(
            f"| `{rule.name}` | {rule.weight:+d} | {rule.where} | {pattern}{check} | {rule.exists_for} |"
        )
    return "\n".join(lines) + "\n"


def render_categories(rules=RULES) -> str:
    """The whole rule table as Markdown: a heading and a table per category"""
    sections = []
    for category in CATEGORIES:
        members = tuple(rule for rule in rules if rule.category == category)
        if not members:
            continue
        kind = "intelligence" if category in INTELLIGENCE else "noise"
        sections.append(f"## `{category}` ({kind})\n\n" + render_table(members))
    return "\n".join(sections)


if __name__ == "__main__":
    print(render_categories(), end="")
