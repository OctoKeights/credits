<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Hard lessons: crypto's hacks, frauds and failures, and the laws they produced

**Covers:** 1983 to 30 November 2026 · **Status:** research notes, not legal or investment advice

This is a timeline of what has gone wrong in crypto, and of what governments, courts and the industry did in response. It covers:

- **hacks and thefts** from exchanges, bridges, smart contracts and wallets;
- **frauds and collapses**, from Ponzi schemes to failed lenders and exchanges;
- **pump-and-dumps and rug pulls**, from ICOs to memecoins;
- **coins that fizzled out**, whether through fraud, bad design or plain neglect;
- **laws, rulings and enforcement** that followed, and the major events in between.

The aim is practical. Nearly every failure below has happened more than once, and Credits should be designed so that none of them can happen to its users. [Section 10](#10-what-credits-takes-from-this) maps each lesson to the part of Credits that answers it. It follows on from [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md), which covers the rules Credits will meet.

**A note on numbers.** Dollar figures are the value at the time of the event unless stated otherwise, and are rounded. Losses are often disputed, and early reports are usually revised. Entries from late 2026 are recent, and their figures may still change; check the sources in [section 11](#11-sources-and-accuracy) before quoting them.

---

## Contents

1. [How to read the timeline](#1-how-to-read-the-timeline)
2. [Before Bitcoin (1983–2008)](#2-before-bitcoin-19832008)
3. [The frontier years (2009–2013)](#3-the-frontier-years-20092013)
4. [Mt. Gox and the first rules (2014–2016)](#4-mt-gox-and-the-first-rules-20142016)
5. [The ICO boom and bust (2017–2018)](#5-the-ico-boom-and-bust-20172018)
6. [Rebuilding, then DeFi summer (2019–2020)](#6-rebuilding-then-defi-summer-20192020)
7. [Mania and the great unwinding (2021–2022)](#7-mania-and-the-great-unwinding-20212022)
8. [The reckoning (2023–2024)](#8-the-reckoning-20232024)
9. [The policy pivot and the biggest heists (2025–2026)](#9-the-policy-pivot-and-the-biggest-heists-20252026)
10. [What Credits takes from this: patterns, records and lessons](#10-what-credits-takes-from-this)
11. [Sources and accuracy](#11-sources-and-accuracy)

---

## 1. How to read the timeline

Each era opens with a short summary, then a table. The **Type** column uses these labels:

| Type | Meaning |
| :--- | :--- |
| **Hack** | Funds stolen through a technical or social-engineering attack |
| **Fraud** | Deliberate deception by the people running a project: Ponzi schemes, fake reserves, exit scams |
| **Collapse** | A failure that wasn't (only) a theft: insolvency, a broken peg, a bank run |
| **Pump** | A pump-and-dump, rug pull or insider dump |
| **Fizzle** | A coin or project that faded out or shut down |
| **Bug** | A protocol or software flaw, exploited or not |
| **Law** | Legislation, regulation or official guidance |
| **Court** | A charge, conviction, sentence, ruling or settlement |
| **Event** | A market or industry milestone that shaped what came next |

Where a story runs over several years (Mt. Gox, FTX, Tornado Cash), the main entry carries the outcome so it can be read in one place, and later entries are kept short.

---

## 2. Before Bitcoin (1983–2008)

Digital cash did not start with Bitcoin. Earlier attempts either needed a company in the middle, which failed or was shut down, or were never adopted. The charge that ended e-gold, operating an **unlicensed money-transmitting business**, is the same one used against privacy-wallet developers almost twenty years later.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| 1983 | Event | David Chaum publishes *Blind Signatures for Untraceable Payments*, the basis of private electronic cash. | The idea of payments a bank can verify but not trace. |
| 1989–1998 | Fizzle | Chaum's **DigiCash** launches eCash. Few banks adopt it, and the company goes bankrupt in 1998. | Good cryptography is not enough without adoption. |
| 1996 | Event | **e-gold** launches: accounts backed by gold, run by one company. It reaches millions of accounts. | |
| 1998 | Event | Wei Dai proposes **b-money**; Nick Szabo describes **bit gold**. | Both later cited as Bitcoin's direct ancestors. |
| 2001 | Fizzle | Dot-com era currencies **Beenz** and **Flooz** close. Flooz had been used by a fraud ring laundering stolen card numbers. | |
| Oct 2001 | Law | The US **PATRIOT Act** tightens 18 U.S.C. §1960, so running an unlicensed money-transmitting business becomes a crime without proof that the operator knew a licence was needed. | The statute behind the e-gold, BitInstant, Samourai and Tornado Cash cases. |
| 2006 | Event | **Liberty Reserve** opens in Costa Rica, with accounts that need no real identity. | Shut down in 2013 (below). |
| 2007–2008 | Court | The US indicts **e-gold** and its founders for money laundering and unlicensed money transmitting. They plead guilty in 2008. | Centrally run digital money can be shut down by suing one company. |
| 31 Oct 2008 | Event | "Satoshi Nakamoto" publishes the **Bitcoin whitepaper**, weeks after Lehman Brothers collapses. | Money with no company in the middle. |

---

## 3. The frontier years (2009–2013)

The first exchanges were hobby projects run on shared servers, and they were robbed constantly. Regulators first noticed Bitcoin through Silk Road, the drug market that used it. By 2013 the US had decided that exchanges are money transmitters but users are not: the line Credits relies on today.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| 3 Jan 2009 | Event | The Bitcoin **genesis block** is mined, carrying a newspaper headline about bank bailouts. | |
| 22 May 2010 | Event | Laszlo Hanyecz pays 10,000 BTC for two pizzas: the first known real-world purchase. | |
| Jul 2010 | Event | **Mt. Gox** opens as a Bitcoin exchange. It is sold to Mark Karpelès in March 2011. | |
| 15 Aug 2010 | Bug | The **value overflow incident**: a bug lets one transaction create about 184 billion BTC. A patched release orphans the block within hours. | The first proof that a code bug can print money, and that a fast fix needs people to coordinate. |
| Feb 2011 | Event | **Silk Road** opens on Tor, taking bitcoin. | Bitcoin's reputation tied to crime for years. |
| Apr–Oct 2011 | Fizzle | The first altcoins: **Namecoin** (April), then clones such as Tenebrix and Fairbrix, which are abandoned within months. **Litecoin** (October) survives. | Most early copies faded; a few found a niche. |
| 13 Jun 2011 | Hack | A user known as **allinvain** reports 25,000 BTC stolen from a Windows PC: the first big personal theft. | |
| 19 Jun 2011 | Hack | **Mt. Gox** is breached through a compromised account. The price on Gox briefly drops to $0.01 and its user database leaks. | |
| Jul 2011 | Fraud | Web wallet **MyBitcoin** disappears with about 79,000 BTC; its anonymous owner is never identified. | The first "not your keys, not your coins" lesson. |
| 1 Mar 2012 | Hack | Hosting company **Linode** is breached, and about 46,000 BTC is taken from Bitcoinica and others whose wallets ran on its servers. | Bitcoinica, already hacked once, winds up. |
| Aug 2012 | Fraud | **Bitcoin Savings & Trust** collapses. Trendon Shavers had taken over 700,000 BTC with promises of 7% a week. | The SEC's first crypto case (2013). The court ruled bitcoin investments can be securities. Shavers later received 18 months. |
| Sep 2012 | Hack | **Bitfloor** loses about 24,000 BTC from unencrypted wallet backups. It closes in 2013. | |
| 11 Mar 2013 | Bug | A Bitcoin software upgrade causes an **accidental chain split**. Developers and miners roll back to the old version within hours. | Upgrades must be coordinated, even soft ones. |
| 18 Mar 2013 | Law | **FinCEN guidance FIN-2013-G001**: administrators and exchangers of virtual currency are money transmitters, but **users are not**. | Still the basic US line between services and self-custody. |
| May 2013 | Court | The US seizes Mt. Gox's US payment account for running an unregistered money business. | |
| 28 May 2013 | Court | The US shuts **Liberty Reserve** for laundering about $6 billion. Founder Arthur Budovsky later gets 20 years. | Anonymous, centralised money is the easiest target there is. |
| Aug 2013 | Law | Germany recognises bitcoin as a **unit of account** ("private money"), taxable but legal. | One of the first national positions. |
| 2 Oct 2013 | Court | The FBI seizes **Silk Road** and arrests Ross Ulbricht. He gets life in 2015, and is pardoned in January 2025. Two federal agents are convicted of stealing bitcoin during the investigation. | Bitcoin was traceable all along: on-chain analysis helped. |
| Oct–Dec 2013 | Fraud | Chinese exchange **GBL** vanishes with about $4 million; dark market **Sheep Marketplace** closes, claiming a theft of 5,400 BTC that users suspected was an exit scam. | |
| 18 Nov 2013 | Law | First US Senate hearing on virtual currencies. The tone is cautiously positive. | |
| 5 Dec 2013 | Law | China's central bank bars banks and payment firms from handling bitcoin. The price roughly halves over the following weeks. | The first of China's many crackdowns. |
| 6 Dec 2013 | Event | **Dogecoin** launches as a joke. | Shows how attention, not design, can drive a coin. |

---

## 4. Mt. Gox and the first rules (2014–2016)

Mt. Gox's failure was the first proof that an exchange holding everyone's coins is a single point of failure. It drove the first dedicated rules: New York's BitLicense, Japan's exchange registration, and tax treatment as property. Then Ethereum arrived, and with it the first big smart-contract hack.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| 26 Jan 2014 | Court | **Charlie Shrem** (BitInstant) is arrested for helping a Silk Road reseller. He later pleads guilty and serves about a year. | Exchanges must police who they serve. |
| 7–28 Feb 2014 | Collapse | **Mt. Gox**, then the largest exchange, halts withdrawals and files for bankruptcy. About 850,000 BTC is missing (around $450 million then); 200,000 BTC is later found in an old wallet. | The coins had been stolen gradually since 2011. BTC-e's Alexander Vinnik was charged in 2017 with laundering them. Karpelès was convicted only of falsifying records (2019, suspended sentence). Creditors began receiving repayment in July 2024, more than ten years later. |
| Mar 2014 | Hack | **Flexcoin** loses 896 BTC and closes; **Poloniex** loses 12% of its BTC. | Many small exchanges are one bug from ruin. |
| 25 Mar 2014 | Law | **IRS Notice 2014-21**: virtual currency is **property** for US tax. Every spend is a taxable disposal. | Why users need records ([FINANCIAL_REGULATION.md §2.7](FINANCIAL_REGULATION.md)). |
| Jul 2014 – Aug 2015 | Law | New York proposes, then adopts, the **BitLicense**, the first licence written for crypto businesses. Several exchanges leave New York rather than apply. | The template for state crypto licensing. |
| 4 Jan 2015 | Hack | **Bitstamp** loses about 19,000 BTC after staff are phished over Skype. | The first big theft by social engineering of exchange staff: the pattern behind most of the largest thefts that followed. |
| 5 May 2015 | Court | FinCEN fines **Ripple Labs** $700,000: the first civil penalty against a virtual currency exchanger. | |
| 30 Jul 2015 | Event | **Ethereum** launches. | General-purpose smart contracts, and a new class of bugs. |
| Aug 2015 – 2018 | Fraud | **GAW Miners / Paycoin** collapses. The coin had a promised $20 floor and fell to cents. Founder Josh Garza later gets 21 months. | |
| 17 Sep 2015 | Law | The US **CFTC** declares bitcoin a **commodity**. | Two US regulators now claim parts of crypto. |
| 22 Oct 2015 | Court | The EU Court of Justice rules (*Hedqvist*) that exchanging bitcoin for currency is **exempt from VAT**. | Treated as a means of payment, not goods. |
| 25 May 2016 | Law | **Japan** amends its Payment Services Act to require exchange registration, in force April 2017. | A direct response to Mt. Gox, which was based in Tokyo. |
| 17 Jun 2016 | Hack | **The DAO**, a $150 million investment fund in code, is drained of 3.6 million ETH through a reentrancy bug. | Ethereum hard-forks on 20 July to return the funds. Holdouts continue the old chain as **Ethereum Classic**. "Code is law" meets its first test. |
| 2 Aug 2016 | Hack | **Bitfinex** loses 119,756 BTC (about $72 million then). It spreads the loss as a 36% cut to every account, repaid later with debt tokens. | In 2022 the US arrests Ilya Lichtenstein and Heather Morgan and recovers about 94,000 BTC (then $3.6 billion). Lichtenstein receives 5 years in November 2024. |
| Nov 2016 | Court | The IRS serves a **"John Doe" summons** on Coinbase for customer records. A court orders details of about 14,000 accounts in 2017. | Exchange records are how tax authorities find crypto income. |

---

## 5. The ICO boom and bust (2017–2018)

Anyone could now raise money by issuing a token. More than $20 billion was raised across 2017 and 2018, and a widely cited 2018 study by Satis Group found that most ICOs by number were scams. Securities regulators responded that most tokens sold to raise money were securities. Then the market fell by more than 80%, and most of those tokens never recovered.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| 2014–Oct 2017 | Fraud | **OneCoin** takes about $4 billion from millions of people, mostly in Europe and Asia. The "coin" never ran on any blockchain. Founder Ruja Ignatova boards a flight to Athens in October 2017 and vanishes. | She is on the FBI's Ten Most Wanted list from 2022. Her brother and several associates are convicted. |
| 2016–Jan 2018 | Fraud | **BitConnect**, a "lending program" promising up to 40% a month, collapses in January 2018 after US state cease-and-desist orders; its token falls about 90% in a day. | Founder Satish Kumbhani is indicted in 2022 and remains a fugitive. |
| 1 Apr 2017 | Law | Japan's exchange registration takes effect, and bitcoin becomes a legal means of payment. | |
| 17–19 Jul 2017 | Hack | The **CoinDash** ICO website is hijacked to swap in the attacker's address ($7 million). Two days later a **Parity** multisig wallet bug lets an attacker take 153,000 ETH (about $30 million); white-hat hackers rescue about 377,000 ETH from other wallets. | |
| 25 Jul 2017 | Law | The SEC's **DAO Report**: tokens sold to raise money can be **securities** under the *Howey* test. | The legal basis for most later ICO cases. |
| 26 Jul 2017 | Court | The US shuts **BTC-e** and Greece arrests Alexander Vinnik, accused of laundering about $4 billion, including Mt. Gox's stolen coins. FinCEN fines BTC-e $110 million. | Vinnik pleads guilty in 2024, and is returned to Russia in a February 2025 prisoner exchange. |
| 1 Aug 2017 | Event | The **block-size war** ends in a split: **Bitcoin Cash** forks off; SegWit activates on Bitcoin later that month. | Splits divide users and value. Bitcoin Cash split again in 2018 (below). |
| 4 Sep 2017 | Law | **China bans ICOs** and orders its exchanges to close. South Korea bans ICOs weeks later. | |
| 6 Nov 2017 | Bug | A user accidentally deletes the library behind **Parity** multisig wallets, **freezing 513,774 ETH** (about $150 million then) forever. A proposal to restore it is rejected. | Shared code can fail everyone at once. |
| Nov–Dec 2017 | Hack | **Tether** reports $31 million USDT stolen. **NiceHash** loses about 4,700 BTC. Korean exchange **Youbit** goes bankrupt after its second hack. | |
| 11 Dec 2017 | Court | The SEC halts the **Munchee** ICO: calling a token a "utility" does not stop it being a security. | |
| Dec 2017 | Event | CBOE and CME launch bitcoin **futures**. Bitcoin peaks near **$19,700** on 17 December. | |
| Jan 2018 | Pump | ICO exit scams peak. **Prodeum** vanishes leaving a one-word insult on its website; Vietnam's **Pincoin/iFan** is accused of taking hundreds of millions. **Centra Tech**, promoted by Floyd Mayweather and DJ Khaled, has its founders charged in April. | The SEC settles with Mayweather and Khaled in November: the first cases over celebrities paid to promote tokens. |
| 26 Jan 2018 | Hack | **Coincheck** (Japan) loses 523 million NEM (about $530 million), kept in a single hot wallet with no multisig: then the largest theft ever. | Japan inspects every exchange, recognises an industry self-regulator, and in 2019 requires cold storage for customer coins. |
| Jan–Mar 2018 | Law | **Facebook, Google and Twitter ban crypto ads.** | |
| Feb 2018 | Hack | Italian exchange **BitGrail** loses 17 million Nano (about $170 million). A court later declares it bankrupt and orders the founder to repay users. | |
| May 2018 | Hack | **51% attacks** on **Bitcoin Gold** ($18 million double-spent) and Verge. Small proof-of-work coins prove cheap to attack with rented hash power. | Ethereum Classic follows in 2019 and 2020. |
| Jun 2018 | Law | An SEC director says **ether is not a security** (the *Hinman* speech). | |
| Jun–Sep 2018 | Hack | Korean exchanges **Coinrail** and **Bithumb** (about $40 million and $30 million), and Japan's **Zaif** (about $60 million). | |
| Sep 2018 | Bug | **CVE-2018-17144**: a Bitcoin Core bug that could have allowed inflation is found, patched and disclosed before anyone exploits it. | Responsible disclosure working. |
| 19 Oct 2018 | Law | **FATF** amends Recommendation 15: virtual asset service providers must be licensed and follow AML rules. The **travel rule** follows in June 2019. | Global AML standard for crypto. |
| Nov 2018 | Court | The SEC fines the **EtherDelta** founder (first unregistered-exchange case) and the **Airfox** and **Paragon** ICOs (first civil penalties for unregistered token sales). | |
| 15 Nov 2018 | Event | Bitcoin Cash splits again, into **BCH and BSV**, after a "hash war". | |
| Dec 2018 | Fizzle | Bitcoin bottoms near **$3,200**, down about 84%. Most ICO tokens are down more than 90%, and thousands of projects stop work. **Basis**, an algorithmic stablecoin, returns its $133 million funding, citing US securities law. | The crypto winter. |
| 2018 | Law | The EU adopts the **Fifth Anti-Money Laundering Directive (AMLD5)**, bringing exchanges and custodial wallet providers under AML rules from January 2020. | |

---

## 6. Rebuilding, then DeFi summer (2019–2020)

The industry spent 2019 rebuilding. Facebook's Libra frightened governments into planning stablecoin laws. In 2020 decentralised finance (DeFi) took off, and with it flash loans: borrow millions for one transaction, manipulate a price, repay, and keep the profit.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| Dec 2018 – Jan 2019 | Fraud | **QuadrigaCX** (Canada) founder Gerald Cotten dies in India; the exchange says it can't reach C$250 million of customer coins in cold wallets only he controlled. | In 2020, Ontario's securities regulator finds he had run it as a fraud: the cold wallets were mostly empty, and he had lost customer money trading. |
| Jan 2019 | Hack | A **51% attack** on **Ethereum Classic** double-spends about $1.1 million; New Zealand's **Cryptopia** is hacked and liquidated. | |
| Apr 2019 | Court | New York's Attorney General sues **Bitfinex and Tether** for covering an $850 million hole with Tether reserves. | Settled in 2021 for $18.5 million, with a ban on serving New Yorkers and required reserve reports. |
| 7 May 2019 | Hack | **Binance** loses 7,000 BTC ($40 million) through phished API keys and 2FA codes. Its insurance fund (SAFU) covers users. | Binance considers rolling back Bitcoin's chain, then drops the idea after criticism. |
| Jun 2019 | Fraud | **PlusToken**, a Chinese wallet Ponzi, collapses with about $2–3 billion in crypto. | Chinese courts convict its organisers in 2020. |
| 18 Jun 2019 | Fizzle | **Facebook announces Libra**, a global stablecoin. G7 governments object; France and Germany vow to block it. Renamed Diem, it is sold off in January 2022. | The direct trigger for the EU's MiCA and for global stablecoin rules. |
| 21 Jun 2019 | Law | **FATF travel rule**: service providers must send sender and recipient details with transfers. | |
| Sep–Oct 2019 | Court | **EOS** (raised $4 billion) settles with the SEC for $24 million. The SEC halts **Telegram's** $1.7 billion token sale; Telegram returns $1.2 billion in 2020. | Raising money with tokens is securities law in the US. |
| 27 Nov 2019 | Hack | **Upbit** (Korea) loses 342,000 ETH (about $50 million). | Korean police later attribute it to North Korea. |
| 2019 | Law | **Wyoming** creates special-purpose crypto bank charters. The IRS issues guidance on forks and airdrops (Rev. Rul. 2019-24) and sends letters to 10,000 crypto holders. | |
| 10 Jan 2020 | Law | **AMLD5** applies across the EU. | |
| Feb 2020 | Hack | Two **flash-loan attacks** on **bZx** take about $1 million. | The start of oracle-manipulation attacks on DeFi. |
| 4 Mar 2020 | Court | India's Supreme Court overturns the central bank's 2018 ban on banks serving crypto firms. | |
| 12 Mar 2020 | Collapse | **"Black Thursday."** Markets crash at the start of the pandemic. Congested Ethereum lets bots win **MakerDAO** liquidation auctions with zero bids, taking about $8 million of collateral. | MakerDAO redesigns its auctions. Decentralised liquidation must work when the network is busiest. |
| Apr 2020 | Hack | **Lendf.me** (dForce) loses $25 million to a reentrancy bug; the attacker returns it. | |
| Jun–Sep 2020 | Fizzle | **DeFi summer.** "Food coins" multiply. **YAM** dies within two days of launch through a bug in its supply code. SushiSwap's anonymous founder sells the developer fund (about $14 million), then returns it. | Unaudited code with millions inside it. Most of these tokens went to zero. |
| 15 Jul 2020 | Hack | Attackers take over **Twitter** accounts of Obama, Biden, Musk and others to post a "double your bitcoin" scam. | A 17-year-old ringleader is sentenced to three years. |
| Jul 2020 | Law | The US **OCC** says national banks may hold crypto in custody for customers. | |
| 24 Sep 2020 | Law | The European Commission proposes **MiCA**, the EU's crypto rulebook. | Adopted in 2023. |
| 25 Sep 2020 | Hack | **KuCoin** loses about $281 million from hot wallets. Most is frozen or recovered. | Attributed to North Korea's Lazarus Group. |
| 1 Oct 2020 | Court | The US charges **BitMEX** founders with failing to run an AML programme. | They plead guilty in 2022; the company in 2025. All are pardoned in March 2025. |
| Oct–Nov 2020 | Hack | **Harvest Finance** ($24 million, flash-loan price manipulation), **Pickle Finance** ($20 million) and others. | |
| 22 Dec 2020 | Court | The SEC sues **Ripple** over $1.3 billion of XRP sales. | A split ruling in 2023 (below). |
| 1 Jan 2021 | Law | The US **Anti-Money Laundering Act of 2020** writes "value that substitutes for currency" into the Bank Secrecy Act. | Crypto formally inside US AML law. |

---

## 7. Mania and the great unwinding (2021–2022)

Crypto reached $3 trillion in value in November 2021. In 2022 it fell apart: Terra's stablecoin collapsed, taking lenders and hedge funds with it, and FTX turned out to have spent its customers' money. Bridges between blockchains became the favourite target of thieves, above all North Korea's.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| Jan–May 2021 | Pump | **Dogecoin** rises more than 100-fold on Reddit and Elon Musk's posts, peaking near $0.73 just before Musk hosts *Saturday Night Live* in May, then falls. | |
| Mar 2021 | Pump | **Meerkat Finance** on BNB Chain disappears with $31 million a day after launch: one of hundreds of rug pulls on cheap new chains. NFT mania begins with Beeple's $69 million sale. | |
| Apr 2021 | Fraud | Turkish exchange **Thodex** shuts suddenly; its CEO, Faruk Fatih Özer, flees to Albania. Estimates of losses range widely. | Extradited in 2023 and sentenced to 11,196 years. Found dead in prison in November 2025. Turkey also banned paying with crypto (April 2021) and brought exchanges under its capital markets regulator in 2024. |
| 28 Apr 2021 | Hack | **Uranium Finance** loses $50 million through a bug in its migration code. | |
| May 2021 | Hack | **Colonial Pipeline** pays a $4.4 million ransom in bitcoin. The DOJ recovers 63.7 BTC a month later. | Ransomware turns crypto into a national-security issue. In September, OFAC sanctions its first exchange (**SUEX**). |
| May–Sep 2021 | Law | Tesla stops taking bitcoin; **China** bans mining (May–June) and declares all crypto transactions illegal (24 September). | Mining moves to the US and Kazakhstan. |
| 9 Jun 2021 | Law | **El Salvador** makes bitcoin legal tender, in force 7 September. Its state wallet, Chivo, has a troubled launch. | In January 2025, to secure an IMF loan, El Salvador makes accepting bitcoin voluntary. |
| Jun 2021 | Collapse | **Iron Finance**, a partly-collateralised stablecoin, suffers a bank run; its TITAN token falls from about $64 to nearly zero in a day. South Africa's **Africrypt** vanishes; claims of a $3.6 billion loss are never substantiated. | Iron Finance was the rehearsal for Terra. |
| 10 Aug 2021 | Hack | **Poly Network** loses $611 million, then the largest DeFi theft. The attacker returns all of it. | |
| Sep 2021 | Bug | A **Compound** upgrade wrongly hands out about $80 million in tokens. Its founder asks users to return them or be reported to the IRS. | Upgrades to live money need the same review as launches. |
| Oct 2021 | Court | The CFTC fines **Tether** $41 million: its reserves were not fully backed for much of 2016–2018. | |
| Oct 2021 | Hack | **Cream Finance** loses $130 million: its third hack that year. | |
| 28 Oct 2021 | Law | **FATF** updates its guidance to cover DeFi, stablecoins and the travel rule in more detail. | |
| 1 Nov 2021 | Pump | The **Squid Game token**: its code stops buyers from selling. It rises to about $2,800, then goes to zero in minutes as its creators take about $3 million. | |
| 10 Nov 2021 | Event | Bitcoin peaks near **$69,000**; the crypto market tops **$3 trillion**. | |
| 15 Nov 2021 | Law | The US **Infrastructure Investment and Jobs Act** widens "broker" to more crypto businesses, requiring them to report customer sales to the IRS. | Leads to Form 1099-DA (2024 regulations). |
| Dec 2021 | Hack | **BadgerDAO** ($120 million, through a malicious script injected into its website), **BitMart** ($196 million, hot wallets), **Vulcan Forged** ($140 million). | Attacks on websites and wallet front-ends, not just contracts. |
| Jan–Mar 2022 | Court | The **Frosties** NFT creators are charged: the first criminal case over an NFT rug pull. | |
| 2 Feb 2022 | Hack | The **Wormhole** bridge loses $325 million through a signature-checking bug. Jump Crypto replaces the funds. | |
| 9 Mar 2022 | Law | US **Executive Order 14067** orders a government-wide study of digital assets. | |
| 23 Mar 2022 | Hack | The **Ronin** bridge for the game *Axie Infinity* loses **$625 million**. Attackers got five of nine validator keys, starting with a fake job offer to an engineer. It goes unnoticed for six days. | The FBI attributes it to **Lazarus Group**; OFAC sanctions the address. Axie's play-to-earn economy fades. |
| Apr 2022 | Hack | **Beanstalk** loses $182 million to a **governance attack**: a flash loan buys enough votes to pass a proposal that pays the attacker, in one transaction. **Fei/Rari** loses $80 million. | |
| Apr–May 2022 | Law | Germany shuts the **Hydra** darknet market; OFAC sanctions the Russian exchange **Garantex** and its first mixer, **Blender.io**. | |
| 7–13 May 2022 | Collapse | **Terra.** The algorithmic stablecoin **UST** loses its peg; the LUNA token used to defend it is minted from about 350 million to 6.5 trillion units and falls to near zero. About **$40 billion** is wiped out. It had been sustained by a 20% yield on its Anchor protocol. | Do Kwon is arrested in Montenegro (2023), extradited to the US, and **sentenced to 15 years** in December 2025. Terraform paid $4.47 billion to settle with the SEC. Terra shaped stablecoin rules in the EU, Korea and the US. |
| Jun–Jul 2022 | Collapse | **Contagion.** **Celsius** freezes withdrawals for 1.7 million users (12 June) and goes bankrupt. Hedge fund **Three Arrows Capital** defaults on about $3.5 billion and is liquidated. **Voyager** fails after 3AC can't repay $650 million. | Celsius CEO Alex Mashinsky is sentenced to 12 years (2025). 3AC's Su Zhu is jailed in Singapore. "Earn" products are treated as securities from then on. |
| 23 Jun 2022 | Hack | **Harmony**'s bridge, secured by a 2-of-5 multisig, loses $100 million to Lazarus. | |
| 30 Jun 2022 | Law | EU institutions agree **MiCA**, and the **Transfer of Funds Regulation** (travel rule) the day before. | |
| 1 Aug 2022 | Hack | The **Nomad** bridge loses $190 million. An upgrade made every message valid, so hundreds of people copied the first attacker's transaction. | |
| 8 Aug 2022 | Law | **OFAC sanctions Tornado Cash**, a mixing protocol: the first sanctions on open-source code. Developer **Alexey Pertsev** is arrested in the Netherlands two days later. | Pertsev is convicted of laundering in May 2024 (64 months, under appeal). US developer **Roman Storm** is convicted in August 2025 of conspiring to run an unlicensed money transmitter; the jury could not agree on laundering and sanctions. In November 2024 a US appeals court rules that immutable smart contracts can't be sanctioned as "property" (*Van Loon v. Treasury*), and Treasury removes the sanctions in March 2025. |
| 15 Sep 2022 | Event | **The Merge**: Ethereum moves to proof of stake, cutting its energy use by more than 99%. | |
| Sep 2022 | Hack | Market maker **Wintermute** loses $160 million: its vanity address came from **Profanity**, a tool whose keys could be recovered. | Weak key generation, again. |
| 6 Oct 2022 | Hack | A bug in the **BNB Chain** bridge lets an attacker mint 2 million BNB (about $570 million). Validators **halt the whole chain**; about $100 million escapes. | Shows how few parties could stop the chain. |
| 11 Oct 2022 | Fraud | **Mango Markets**: Avraham Eisenberg pushes up the price of the MNGO token and borrows $114 million against it, calling it "a highly profitable trading strategy". | Convicted of fraud in 2024; a judge **overturns** the conviction in May 2025. Whether market manipulation of DeFi code is a crime remains unsettled. |
| 2–11 Nov 2022 | Fraud | **FTX.** A CoinDesk report shows Alameda Research, FTX's sister firm, holding mostly FTX's own FTT token. Binance says it will sell its FTT; customers withdraw about $6 billion in three days; FTX halts withdrawals and files for bankruptcy on 11 November, with an **$8 billion hole** in customer funds. That night $477 million is stolen from FTX's wallets. | Sam Bankman-Fried is convicted on seven counts and **sentenced to 25 years** (March 2024). The estate repaid customers more than 100% of their claims from 2025, but valued at November 2022 prices, so they missed the rise in prices since. |
| Nov 2022 – Jan 2023 | Collapse | Contagion from FTX: **BlockFi** goes bankrupt, **Genesis** halts withdrawals and files, and **Gemini Earn** is frozen. | |
| Nov 2022 | Law | New York pauses new fossil-fuelled proof-of-work mining permits. | |
| Dec 2022 | Law | **Hong Kong** legislates licensing for crypto exchanges, in force June 2023. The **OECD** publishes the **Crypto-Asset Reporting Framework (CARF)**. | |
| 2022 | Event | Hacks reach a then-record of about **$3.8 billion** for the year. North Korea takes about $1.7 billion of it. | |

---

## 8. The reckoning (2023–2024)

Regulators caught up. US agencies sued the largest exchanges, Binance pleaded guilty, and the EU, Korea and others passed full rulebooks. At the same time, the US prosecuted the developers of privacy tools. Bitcoin itself was brought into regulated finance through exchange-traded funds.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| Jan 2023 | Law | US bank regulators warn banks about crypto risks. The industry calls the pressure that follows "Operation Choke Point 2.0". | |
| Feb 2023 | Court | **Kraken** pays $30 million and ends US staking; New York orders **Paxos** to stop minting Binance's BUSD stablecoin. | |
| 8–12 Mar 2023 | Collapse | Crypto banks **Silvergate** and **Signature** fail, alongside Silicon Valley Bank. **USDC** falls to about $0.87 when Circle discloses $3.3 billion stuck at SVB, and recovers when deposits are guaranteed. | A "fully backed" stablecoin is only as safe as the banks holding its reserves. GENIUS (2025) responds by requiring cash and Treasury bills. |
| 13 Mar 2023 | Hack | **Euler Finance** loses $197 million. The attacker returns all of it within weeks. | |
| Mar 2023 | Court | The **CFTC sues Binance** and Changpeng Zhao (CZ). Do Kwon is arrested in Montenegro. | |
| Apr 2023 | Pump | The **PEPE** memecoin reaches billions in market value within weeks of launch, with no product. | The memecoin cycle restarts. |
| May–Jul 2023 | Collapse | Bridge operator **Multichain**'s CEO is detained by Chinese police in May; in July $126 million leaves its bridges. It turns out he alone held the keys. | |
| 31 May 2023 | Law | The EU signs **MiCA** and the **Transfer of Funds Regulation** into law. Stablecoin rules apply from June 2024, the rest from 30 December 2024. | The first comprehensive crypto rulebook of a major economy. |
| Jun 2023 | Hack | **Atomic Wallet** users lose about $100 million to Lazarus. | |
| 5–6 Jun 2023 | Court | The **SEC sues Binance and Coinbase**, calling tokens such as SOL and ADA securities. | Both cases are dropped in 2025. |
| 8 Jun 2023 | Court | The CFTC wins a judgment against **Ooki DAO**: a DAO can be held liable as an unincorporated association. | |
| 13 Jul 2023 | Court | *SEC v. Ripple*: XRP sold on exchanges to the public was **not** a securities sale; $728 million sold directly to institutions **was**. | Ripple pays $125 million (2024); both sides drop their appeals in 2025. |
| 18 Jul 2023 | Law | **South Korea** passes the **Virtual Asset User Protection Act**, in force July 2024: segregated customer funds, insurance and a market-manipulation offence. | A direct response to Terra. |
| 30 Jul 2023 | Bug | A **Vyper compiler** bug lets attackers drain about $70 million from Curve pools. | Bugs can sit below the contract, in the compiler. |
| Aug 2023 | Bug | The **"Milk Sad"** flaw: a popular command-line tool (Libbitcoin's `bx`) generated wallets from a 32-bit seed, and they are emptied. | Weak randomness, a pattern that returns in 2026. |
| Aug 2023 | Court | Tornado Cash developers **Roman Storm** and Roman Semenov are charged. The DC Circuit rules that the SEC must reconsider **Grayscale**'s bitcoin fund (29 August). | |
| Sep 2023 | Fraud | Hong Kong's **JPEX**, an unlicensed exchange promoted by influencers, freezes about $200 million belonging to 2,600 users. Arrests include influencers. | Hong Kong tightens its licensing and promotion rules. |
| Sep–Nov 2023 | Hack | **Mixin** ($200 million), **Stake.com** ($41 million, Lazarus), **CoinEx** ($70 million), **Poloniex** ($120 million), **HTX** ($113 million), **KyberSwap** ($48 million). | |
| 8 Oct 2023 | Law | The **UK** applies its rules for crypto promotions: risk warnings, a 24-hour cooling-off period for new investors, and a ban on referral bonuses. | |
| 17 Oct 2023 | Law | The EU adopts **DAC8**, requiring crypto providers to report users' transactions to tax authorities from 2026. | |
| 21 Nov 2023 | Court | **Binance pleads guilty** to AML and sanctions violations and pays **$4.3 billion**; CZ steps down and pleads guilty. | CZ serves four months in 2024 and is pardoned in October 2025. |
| 14 Dec 2023 | Hack | The **Ledger Connect Kit** library is replaced with a wallet drainer after a former employee is phished. Websites that load it drain about $600,000 in hours. | Supply-chain attacks on wallet software. |
| 2023 | Event | The FBI reports about **$3.9 billion** of US losses to crypto investment fraud in 2023, much of it "pig butchering" run from forced-labour compounds in South-East Asia. | |
| 9–11 Jan 2024 | Event | The SEC's X account is hijacked through a SIM swap to falsely announce ETF approval. The next day the SEC **approves spot bitcoin ETFs**; ether ETFs follow in July. | Bitcoin enters mainstream portfolios. |
| Mar–Jun 2024 | Court | **SBF** gets 25 years (March); **Terraform** and Kwon are found liable by a jury (April) and settle for $4.47 billion (June); **Pertsev** is convicted (May). | |
| 24 Apr 2024 | Court | **Samourai Wallet**'s founders are arrested for running an unlicensed money transmitter and laundering, though the wallet never held users' funds. | They plead guilty in 2025 and are sentenced to **five and four years** (November 2025). Other privacy services close or leave the US. |
| 22 May 2024 | Law | The US House passes **FIT21**, a market-structure bill. It dies in the Senate. | |
| 31 May 2024 | Hack | **DMM Bitcoin** (Japan) loses 4,502 BTC (about $305 million). | The FBI attributes it to North Korea's **TraderTraitor**, who posed as a recruiter to an employee of DMM's wallet-software vendor. DMM closes. |
| May–Jun 2024 | Law | The EU adopts the **Anti-Money Laundering Regulation (AMLR)**, applying from 10 July 2027: it bars regulated providers from handling **anonymity-enhancing coins**. It also creates a new EU AML authority, **AMLA**. | The rule Credits must meet most carefully ([FINANCIAL_REGULATION.md §2.1](FINANCIAL_REGULATION.md)). |
| 30 Jun 2024 | Law | MiCA's **stablecoin rules** apply. Tether's USDT, not authorised under MiCA, is delisted from EU exchanges over the next year. | |
| Jul 2024 | Law | Final IRS regulations create **Form 1099-DA** for broker reporting from 2025. Turkey's exchange licensing law takes effect. | |
| 18 Jul 2024 | Hack | India's **WazirX** loses $235 million from a multisig wallet to Lazarus. | Users wait over a year for partial repayment. |
| 2024 | Pump | **Memecoin season.** pump.fun lets anyone launch a token in seconds; millions are created and most die within days. Celebrity tokens crash, including Caitlyn Jenner's and the **HAWK** token (December), which lost most of its value within hours amid pump-and-dump accusations. | |
| Oct 2024 | Hack | **Radiant Capital** loses $50 million after malware on developers' devices made signers approve transactions they didn't see. | |
| Nov–Dec 2024 | Event | Donald Trump wins the US election on a pro-crypto platform; bitcoin passes **$100,000** on 5 December. | |
| 26 Nov 2024 | Court | *Van Loon v. Treasury* (Fifth Circuit): immutable smart contracts aren't "property" that can be sanctioned. | |
| 30 Dec 2024 | Law | **MiCA fully applies.** The EU **travel rule** applies to every crypto transfer, with no minimum, plus wallet-ownership checks for self-hosted wallets above €1,000. | Why Credits added ownership proofs. |

---

## 9. The policy pivot and the biggest heists (2025–2026)

US policy reversed. The government dropped most cases against crypto firms, pardoned several founders, and passed its first stablecoin law. Thefts, meanwhile, set new records: almost all of the largest were run by North Korea, and the very largest broke no smart contract at all: they went through people, devices and signing systems.

| Date | Type | What happened | What followed |
| :--- | :--- | :--- | :--- |
| Jan 2025 | Hack | **"Wrench attacks."** Ledger co-founder David Balland and his wife are kidnapped in France (a finger is cut off for a ransom video) and rescued. A wave of kidnappings and attempts follows in France and elsewhere. | Physical safety becomes part of self-custody. |
| 17–19 Jan 2025 | Pump | The **$TRUMP** memecoin launches days before the inauguration, peaking near $73; **$MELANIA** follows. Both fall more than 80% within months. In May, the largest holders are invited to dinner with the President. | US senators ask the SEC to investigate. |
| 21–23 Jan 2025 | Law | **Ross Ulbricht is pardoned.** The SEC sets up a crypto task force and withdraws its custody accounting rule (SAB 121). An **executive order** bans work on a US central bank digital currency. | |
| 29 Jan 2025 | Law | **El Salvador** makes accepting bitcoin voluntary, under its IMF agreement. | |
| 14 Feb 2025 | Pump | **LIBRA.** Argentina's President Javier Milei posts a link to a new token. It reaches about $4.5 billion in value, then falls more than 90% within hours, as insiders cash out over $100 million. | Lawsuits and an Argentine congressional investigation. Milei deletes the post. |
| 21 Feb 2025 | Hack | **Bybit** loses about **$1.46 billion** of ether, then the largest theft ever. Attackers compromised a developer's machine at **Safe{Wallet}**, Bybit's multisig provider, and changed what Bybit's signers saw, so they approved a transfer they couldn't read ("blind signing"). | The FBI attributes it to TraderTraitor within days. Bybit stays solvent and covers users. |
| Feb–May 2025 | Court | The SEC drops its cases against **Coinbase**, Kraken, Consensys, **Binance** and others; its staff say most **memecoins are not securities**. | The end of "regulation by enforcement" in the US. |
| Mar 2025 | Law | An executive order creates a **US Strategic Bitcoin Reserve** from forfeited coins. Treasury **delists Tornado Cash**. US and European police seize **Garantex**. The **BitMEX** founders are pardoned. | |
| 7 Apr 2025 | Law | A DOJ memo, **"Ending Regulation by Prosecution"**, disbands its crypto enforcement team and stops charging platforms for what their users do. In August, a DOJ official says developers of truly decentralised, non-custodial software who lack criminal intent won't be charged as money transmitters. | |
| 10 Apr 2025 | Law | Congress repeals the IRS rule that would have treated **DeFi front-ends as brokers**: the first crypto bill signed into US law. | |
| 13 Apr 2025 | Collapse | **Mantra's OM** token falls about 90% in an hour, erasing about $5.5 billion. Critics point to how much of the supply insiders held; the team blames forced liquidations. | |
| May 2025 | Court | **Mashinsky** gets 12 years. SafeMoon's CEO is convicted (sentenced to 100 months in February 2026). | |
| 15 May 2025 | Hack | **Coinbase** discloses that bribed overseas support staff leaked customer data, which was used to impersonate Coinbase and trick customers. It refuses a $20 million ransom. | Stolen personal data drives impersonation scams. |
| 22 May 2025 | Hack | **Cetus**, an exchange on the Sui blockchain, loses $223 million to a bug in its overflow check. Sui's validators **freeze about $162 million** of the stolen funds, and governance later returns them. | Users got their money back, but the chain showed it could freeze funds. |
| May 2025 | Law | **Hong Kong** passes a stablecoin licensing law, in force August 2025. | |
| 18 Jun 2025 | Hack | Iran's largest exchange, **Nobitex**, loses about $90 million to a pro-Israel hacking group, which **burns** the coins rather than keeping them. | Crypto as a target in a war. |
| 17–18 Jul 2025 | Law | **"Crypto Week."** The US signs the **GENIUS Act**, its first federal stablecoin law: 1:1 reserves in cash and Treasury bills, monthly disclosure, no interest paid to holders, and issuers that can freeze tokens on lawful orders. The House passes the **CLARITY Act** on market structure (294–134) and a ban on a government digital currency. | |
| Jul 2025 | Hack | India's **CoinDCX** ($44 million), **GMX** ($42 million, mostly returned), **BigONE** ($27 million). | |
| Aug 2025 | Court | **Roman Storm** is convicted on the unlicensed money-transmitting count. **Do Kwon** pleads guilty. | |
| Sep 2025 | Law | The SEC adopts **generic listing standards**, opening the way for ETFs on Solana, XRP and other coins. | |
| 6 Oct 2025 | Event | Bitcoin reaches a record of about **$126,000**. | |
| 10–11 Oct 2025 | Collapse | **The largest liquidation in crypto history:** about **$19 billion** of leveraged positions is closed in a day after a US tariff announcement. On Binance, the USDe stablecoin briefly trades near $0.65 because Binance priced it from its own order book. | Binance pays about $283 million in compensation. Leverage, not hacks, caused the biggest single-day loss. |
| 14 Oct 2025 | Court | The US files to forfeit **127,271 BTC** (about $15 billion) from **Prince Group**, a Cambodian conglomerate accused of running scam compounds with forced labour: the largest forfeiture action ever. The US and UK sanction 146 targets. | |
| 23 Oct 2025 | Court | **CZ is pardoned.** | |
| 3–4 Nov 2025 | Hack | **Balancer** V2 pools lose about $128 million to a rounding bug, despite many audits. **Stream Finance** discloses a $93 million loss by an outside fund manager; its "yield-bearing stablecoin" xUSD falls to about $0.30 and takes others with it. | |
| Nov 2025 | Court | **Samourai Wallet**'s founders get five and four years. In London, **Qian Zhimin** gets 11 years 8 months over a Chinese investment fraud, after the UK seized about 61,000 BTC from her. | |
| 2 Dec 2025 | Law | The UK's **Property (Digital Assets etc) Act 2025** confirms that crypto can be owned as personal property under English law. | Clearer rules for theft, insolvency and inheritance. |
| 11 Dec 2025 | Court | **Do Kwon is sentenced to 15 years.** The judge calls it a fraud "of epic, generational scale". | |
| 2025 | Event | More than **$3 billion** is stolen in 2025, about two-thirds by North Korea. | |
| 1 Jan 2026 | Law | **DAC8** and **CARF** reporting begin: crypto providers in the EU and dozens of other countries start collecting users' transactions for tax authorities. | |
| Jan 2026 | Pump | A memecoin promoted by former New York mayor **Eric Adams** falls about 80% within minutes of launch, drawing rug-pull accusations. **Step Finance** (Solana) loses about $30 million after its executives' devices are compromised. | |
| Feb 2026 | Law | The UK makes its **cryptoasset regulations** under the Financial Services and Markets Act. The FCA opens applications in September 2026; the regime starts on 25 October 2027. | |
| Feb 2026 | Court | A money launderer for a pig-butchering ring is sentenced in his absence to the **20-year maximum**. | |
| 17 Mar 2026 | Law | The SEC issues guidance sorting tokens into digital commodities, collectibles, tools and stablecoins, with only tokenised securities under securities law. | |
| 1 Apr 2026 | Hack | **Drift**, Solana's largest perpetuals exchange, loses about **$285 million** in minutes. Attackers took over its Security Council's admin rights using transactions signers had pre-approved, days after the council cut its multisig to 2 of 5 and removed its time delay. | Investigators suspect North Korea, after a months-long operation. Removing a time delay removed the chance to stop it. |
| Apr 2026 | Event | Bitcoin developers propose **BIP-361**, a phased sunset of old signature types that would **freeze coins** left in addresses vulnerable to quantum computers. BIP-360, a new quantum-safer output type, is added to the proposals list. | The community must choose between frozen coins and stolen ones. See [QUANTUM_READINESS.md](QUANTUM_READINESS.md). |
| 18 Apr 2026 | Hack | **KelpDAO** loses 116,500 rsETH (about $292 million) from its bridge. Its messages were checked by a **single verifier**; attackers compromised that verifier's servers and knocked out the backups so it failed over to them. | LayerZero, which ran the verifier, blames Lazarus, apologises, and stops signing for one-verifier set-ups. Lending markets that accepted rsETH take bad debt. |
| 1 Jul 2026 | Law | MiCA's **transition period ends**: crypto firms without MiCA authorisation must stop serving EU customers. | |
| 15 Jul 2026 | Law | **Japan** passes amendments moving crypto under its **Financial Instruments and Exchange Act**, with insider-trading rules, in force within a year. | |
| 30 Jul – Aug 2026 | Bug | **Coldcard.** A 2021 firmware change meant some Coldcard hardware wallets made seeds **without calling the hardware random number generator**, leaving about 40 bits of real randomness. Attackers sweep thousands of addresses in waves; estimates reach 1,600–2,000 BTC (about $100–130 million). Users who had added dice rolls or a strong passphrase were safe. | Coinkite suspects the attacker used AI to find the flaw. A patch can't fix existing seeds: owners must make new ones and move their funds. |
| 6–7 Sep 2026 | Bug | A bug in **Elements**, the software behind Blockstream's **Liquid** sidechain, lets about 4,000 unbacked L-BTC be redeemed for **3,996 real BTC** (about $320 million). The taker returns 3,400 BTC the next day and keeps about 600. | Liquid pauses peg-ins and peg-outs until a patch ships. |
| 15 Sep 2026 | Law | The US Senate **fails to advance the CLARITY Act**, 49–50 (60 votes needed), over ethics rules for officials' crypto holdings and interest on stablecoins. | US market-structure law is stalled for this Congress. |
| 17 Sep 2026 | Law | The SEC grants a five-year **"innovation exemption"** for trading venues for tokenised stocks. | |
| 24 Sep 2026 | Hack | **Bitget** loses about $350–390 million from hot and warm wallets. Attackers used **zero-day exploits in two security appliances**, then faked transaction data to pass its approval process. | North Korea is suspected. Bitget's user protection fund covers the loss. |
| 29 Oct 2026 | Hack | **Binance** loses about **$6.3 billion**, the largest theft in history and more than four times Bybit's. North Korean attackers spent months inside, starting with a fake job interview and malicious developer tools. They then used Ethereum's **EIP-7702** to delegate a hot wallet to their own code, which swept funds for nearly four hours: its multi-party signing system had no single key that could cancel the delegation. | The FBI names TraderTraitor two days later. Tether and Circle freeze about $3 billion of stablecoins; the DOJ moves to seize over $1 billion. Binance covers users and reopens withdrawals from 1 November. |
| Nov 2026 | Collapse | Bitcoin has its **worst month since June 2022** (down about 23%) and falls below $60,000. The **WLFI** token of World Liberty Financial, a Trump-linked project, hits record lows, and its **USD1** stablecoin briefly trades at $0.94 on Binance before arbitrage restores it. | Still developing at the time of writing. |

---

## 10. What Credits takes from this

### 10.1 The patterns that keep repeating

| Pattern | Examples | How often |
| :--- | :--- | :--- |
| **Someone else holding your coins.** A company that holds customer funds can lose, lend, spend or be robbed of them. | MyBitcoin, Mt. Gox, QuadrigaCX, Celsius, FTX, and every exchange hack | Every era |
| **People, not code, are the weak point.** Phishing, fake job offers, malicious tools and bribed staff get the keys. | Bitstamp 2015, Ronin, DMM, Radiant, Bybit, Coinbase 2025, Drift, Bitget, Binance 2026 | Most of the largest thefts since 2022 |
| **Signing what you can't see.** Signers approve a transaction their screen misrepresents. | Radiant, Bybit, Drift | Rising |
| **Bridges and lone verifiers.** One small key set or one verifier guards a pool of locked funds. | Ronin, Harmony, Nomad, Wormhole, Multichain, KelpDAO, Liquid | Over $2 billion stolen |
| **Weak randomness.** Keys made from too little real entropy can be recomputed. | Profanity, Milk Sad, Coldcard | Recurring, and AI makes the search faster |
| **Bugs that create money.** A flaw lets someone mint or redeem coins that shouldn't exist. | Bitcoin 2010, BNB bridge, Cetus, Liquid | Every few years |
| **Yields too good to be true.** High fixed returns paid from new deposits or a token's own price. | Bitcoin Savings & Trust, BitConnect, OneCoin, Anchor (Terra), Celsius | Every cycle |
| **Pegs held up by belief.** Algorithmic or under-reserved stablecoins break in a bank run. | Iron Finance, Terra, Stream's xUSD, USDC (bank risk), USD1 | Every cycle |
| **Insiders holding the supply.** Pre-mined or launch-sniped tokens dumped on later buyers. | ICOs, Squid Game, HAWK, $TRUMP, LIBRA, Mantra | Every cycle, faster each time |
| **Governance and price manipulation.** Votes or prices moved within one transaction. | Beanstalk, Harvest, Mango, Drift | Common in DeFi |
| **Removing safety delays.** Time locks and delays cut to save time. | Drift 2026 | Rare but decisive |
| **Physical coercion.** Holders threatened or kidnapped for their keys. | France 2025 and since | Rising |
| **State hackers.** North Korea funds its weapons programmes from crypto theft. | Ronin to Binance 2026 | The largest single source of stolen crypto |

### 10.2 How the law responded, in four waves

1. **2013–2016: money transmission and tax.** FinCEN's guidance, the BitLicense, Japan's registration law and property tax treatment. Exchanges became regulated businesses; users holding their own coins did not.
2. **2017–2019: securities and AML.** The SEC's DAO Report and ICO cases, China's bans, the FATF standards and the travel rule. Raising money with tokens became securities law.
3. **2022–2025: full rulebooks.** MiCA, the EU travel rule, Korea's user-protection law, Hong Kong's licensing, the US GENIUS Act, the UK regime and Japan's move to securities-style law. Most were direct responses to Terra and FTX: segregated customer funds, real reserves for stablecoins, and penalties for market manipulation.
4. **Running alongside: privacy and developers.** Sanctions on Tornado Cash and prosecutions of its developers and of Samourai, followed by partial retreat: *Van Loon*, the delisting, and the DOJ's 2025 change of policy. The EU's AMLR ban on anonymity-enhancing coins takes effect in July 2027.

The rules nearly always target the **intermediary**: the exchange, lender, issuer or promoter. Where they reached developers of non-custodial software, the outcome has been contested and inconsistent.

### 10.3 The coin graveyard

| Coin or project | Years | How it ended |
| :--- | :--- | :--- |
| DigiCash | 1989–1998 | Never adopted; bankrupt |
| e-gold | 1996–2009 | Prosecuted; closed |
| Liberty Reserve | 2006–2013 | Shut down for laundering |
| Paycoin | 2014–2015 | Promised price floor; Ponzi |
| OneCoin | 2014–2017 | No blockchain; founder vanished |
| BitConnect | 2016–2018 | Ponzi; collapsed in a day |
| Basis | 2017–2018 | Algorithmic stablecoin; returned funds before launch |
| Countless ICO tokens | 2017–2019 | Projects abandoned; tokens worthless |
| Libra / Diem | 2019–2022 | Blocked by regulators; sold |
| YAM and the "food coins" | 2020 | Bugs and abandonment |
| Iron Finance (TITAN) | 2021 | Bank run |
| Squid Game token | 2021 | Rug pull |
| TerraUSD and LUNA | 2018–2022 | Peg collapse, about $40 billion |
| FTT | 2019–2022 | Exchange token of a fraudulent exchange |
| Celsius (CEL) | 2017–2022 | Lender bankrupt |
| Axie Infinity's play-to-earn economy | 2021–2022 | Hacked bridge; in-game token inflation |
| Most memecoins | 2024– | Most fall to near zero within days of launch |

Some coins born as jokes or forks survive (Dogecoin, Ethereum Classic, Bitcoin Cash), but most lose relevance. Lasting coins have had either real use or a committed community, and usually both.

### 10.4 The largest thefts

| Rank | Victim | Year | Approximate loss | Attacker or cause |
| :---: | :--- | :---: | :--- | :--- |
| 1 | Binance | 2026 | $6.3 billion | North Korea (TraderTraitor), EIP-7702 delegation |
| 2 | Bybit | 2025 | $1.46 billion | North Korea, compromised multisig interface |
| 3 | Ronin bridge | 2022 | $625 million | North Korea, validator keys |
| 4 | Poly Network | 2021 | $611 million | Returned |
| 5 | BNB Chain bridge | 2022 | $570 million | Proof bug; most frozen |
| 6 | Coincheck | 2018 | $530 million | Single hot wallet |
| 7 | FTX (bankruptcy night) | 2022 | $477 million | SIM swap |
| 8 | Mt. Gox | 2011–2014 | $450 million then (850,000 BTC) | Long-running theft |
| 9 | Bitget | 2026 | $350–390 million | Zero-days in security appliances |
| 10 | Wormhole | 2022 | $325 million | Signature-checking bug |
| 11 | Liquid | 2026 | $320 million | Software bug; mostly returned |
| 12 | DMM Bitcoin | 2024 | $305 million | North Korea, vendor compromise |
| 13 | KelpDAO | 2026 | $292 million | Single-verifier bridge |
| 14 | Drift | 2026 | $285 million | Admin takeover |
| 15 | KuCoin | 2020 | $281 million | North Korea, hot wallets |

Valued at today's prices, Mt. Gox's 850,000 BTC and Bitfinex's 119,756 BTC would rank far higher.

### 10.5 What this means for Credits

Each pattern above, with the part of Credits that answers it, or the gap that remains.

| Lesson | Credits' answer | Status |
| :--- | :--- | :--- |
| Don't let anyone hold users' coins | Self-custody wallets; the project holds no keys or money and takes no cut of fees ([FINANCIAL_REGULATION.md §2.3](FINANCIAL_REGULATION.md)) | Built, Policy |
| Give victims time to react | The **24-hour Safety Vault** with `emergency_cancel`: a stolen key can't empty savings at once. Drift and Binance both had minutes to hours, with no way to stop the transfer | Built |
| Never sign blind | **Review screens before every money action** show what will actually happen. Keep them on the device, not in a web page an attacker could change | Built |
| Keys need real randomness | Every secret now comes from the operating system's random number generator ([QUANTUM_READINESS.md §3](QUANTUM_READINESS.md)). Seeds now carry a version mark, so the wallets spot ones made by earlier, guessable builds (even restored from words), block mainnet for them, and walk the user through moving to a new wallet: the Coldcard lesson exactly. | Built |
| Avoid bridges and lone verifiers | Atomic **swaps** instead of wrapped coins, so no pool of locked funds waits to be stolen ([CRYPTO_PROTOCOL_COMPARISON.md](CRYPTO_PROTOCOL_COMPARISON.md)) | Built (Bitcoin, Lightning and EVM swaps; the EVM contract is not yet audited) |
| No pegs held up by belief | No algorithmic stablecoin, no price basket, and no loan between people. Issuance is a fixed declining schedule. Each seal publishes verified work per credit | Built in design |
| No insider supply | Fair launch: no premine, no venture allocation, no token sale. Every Credit is earned | Built |
| Be ready for quantum computers before they arrive | Mainnet accepts only **hybrid Schnorr + ML-DSA-65** accounts from genesis, so Credits never has to choose between freezing old coins and letting them be stolen, as Bitcoin now does | Built |
| Votes can be bought | No coin-weighted voting on mainnet. Rules change only through releases that 85% of compute signals for, then a 30-day grace period, and emission, the 0% premine and the absence of freeze or clawback can never change ([UPGRADES.md](UPGRADES.md)). Beanstalk is the warning | Built: mainnet's rules refuse polls (`polls_enabled: false`), and the 85% compute-signal tally is built and tested ([UPGRADES.md §9](UPGRADES.md)) |
| Don't keep a freeze switch | No freeze, blacklist or seizure keys in the protocol. Cetus and BNB Chain show such a switch gets used, and once it exists, regulators can demand it | Built, Policy |
| Protect the software supply chain | Every desktop and node updater requires a classical signature and a hybrid Schnorr + ML-DSA-65 signature under one pinned key, which may be a k-of-n policy. Releases are built reproducibly and keyholders sign only after three independent builders agree ([REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md)). **Gap:** that key is not yet pinned, and a public append-only log of release hashes is not built ([FINANCIAL_REGULATION.md §2.9](FINANCIAL_REGULATION.md)). Ledger 2023 and Safe{Wallet} 2025 are the warning | Built in part |
| Operators are targets too | **Gap:** the project's validators, gateway and release machines are exactly what North Korea goes after. Before mainnet: hardware keys, separate signing machines, no single admin and no development tools on signing hosts, and a widened validator set | Policy, to do |
| Physical coercion | Safety Vault delays and the option of a multisig account limit what a coerced user can hand over at once. A duress PIN opens a separate decoy wallet, and a silent SOS from that wallet lets guardians the owner chose cancel a queued vault withdrawal ([GETTING_STARTED.md](GETTING_STARTED.md)). Never publish who holds large amounts | Built in part |
| Users need records | Encrypted on-device history and tax export ([FINANCIAL_REGULATION.md §2.7](FINANCIAL_REGULATION.md)) | Built |
| Ownership proofs for exchanges | `xcrown1_` ownership proofs for the EU travel rule | Built |

The pattern to remember: the biggest losses rarely came from broken cryptography. They came from trust placed in one company, one key, one verifier, one device or one person. Credits removes as many of those single points as it can, and slows down the rest.

---

## 11. Sources and accuracy

**How this was compiled.** Entries up to mid-2026 draw on court records, regulator announcements, company post-mortems and widely reported news, as summarised in public reference works. Entries from mid-2026 onwards were checked against recent reporting in November 2026. Figures for the newest incidents vary between sources; where they did, this document gives a range or the figure most sources agree on.

**Recent incidents (2026):**

- Binance hack: [CoinDesk](https://www.coindesk.com/business/2026/11/03/binance-s-usd6-3-billion-hack-began-with-a-fake-job-interview-exchange-says), [TRM Labs](https://www.trmlabs.com/resources/blog/north-korea-steals-usd-6-36-billion-from-binance-in-the-largest-hack-in-history), [Elliptic](https://www.elliptic.co/insights/binance-largest-hack-in-history/)
- Bitget: [The Block](https://theblock.co/news/markets/2026-09-24-more-than-170-million-in-crypto-moves-from-bitget-wallets-unidentified-address-416345), [BleepingComputer](https://bleepingcomputer.com/news/security/bitget-hacked-via-zero-day-in-third-party-security-products)
- Liquid: [The Block](https://theblock.co/news/defi/2026-09-07-liquid-network-attacker-says-they-will-return-most-of-4000-btc-after-bug-fix-413673), [Cointelegraph](https://cointelegraph.com/news/liquid-white-hats-return-270m-bitcoin-network-restart)
- Coldcard: [BleepingComputer](https://bleepingcomputer.com/news/security/coldcard-wallet-rng-flaw-likely-linked-to-88-million-bitcoin-theft), [Trezor](https://trezor.io/blog/insights/lessons-from-the-coldcard-incident)
- KelpDAO: [CoinDesk](https://www.coindesk.com/tech/2026/04/20/layerzero-blames-kelp-s-setup-for-usd290-million-exploit-attributes-it-to-north-korea-s-lazarus), [The Block](https://theblock.co/post/400629/layerzero-issues-public-apology-for-kelp-dao-exploit-response-admits-fault-in-single-verifier-setup)
- Drift: [TRM Labs](https://trmlabs.com/resources/blog/north-korean-hackers-attack-drift-protocol-in-285-million-heist), [Halborn](https://www.halborn.com/blog/post/explained-the-drift-hack-april-2026)
- CLARITY Act vote: [American Banker](https://www.americanbanker.com/news/crypto-market-structure-bill-fails-in-senate-vote-49-50), [DLA Piper](https://www.dlapiper.com/en/insights/publications/2026/09/senate-fails-to-advance-the-clarity-act)
- SEC innovation exemption: [The Block](https://theblock.co/news/regulation/2026-09-17-sec-releases-innovation-exemption-415324)
- BIP-361: [The Block](https://www.theblock.co/news/ecosystems/2026-04-15-bitcoin-researchers-propose-phased-sunset-of-legacy-signatures-to-address-quantum-risks-397556)
- November 2026 market and USD1: [The Block](https://www.theblock.co/news/defi/2026-11-28-wlfi-plunges-to-record-low-as-trump-backed-project-props-up-loan-on-protocol-co-founded-by-its-cto-447602)

**Late 2025 confirmations:** Do Kwon's sentence ([Bloomberg](https://www.bloomberg.com/news/articles/2025-12-11/do-kwon-gets-15-years-in-prison-for-40-billion-terraform-fraud)), the Samourai sentences ([US Attorney, SDNY](https://www.justice.gov/usao-sdny/pr/founders-samourai-wallet-cryptocurrency-mixing-service-sentenced-five-and-four-years)), the UK property act ([Law Commission](https://lawcom.gov.uk/news/the-property-digital-assets-etc-act-2025-has-received-royal-assent/)) and Thodex ([The Block](https://www.theblock.co/news/regulation/2025-11-01-ceo-of-collapsed-thodex-exchange-found-dead-in-turkish-prison-while-serving-11196-year-sentence-report-377170)).

**Corrections.** If an entry here is wrong or out of date, correct it with a source, and keep the date and figures as they were reported at the time where that matters for the lesson.
