# 4. Reference audit (original bibliography, 25 entries)

Checked 2026-12-14 against DOI/Crossref, DBLP, DOAJ, publisher pages or full text.

**Status key**
- **OK**: verified and relevant.
- **FIX**: real, but some metadata was wrong.
- **DROP-irr**: real, but does not support the claim it is cited for.
- **DROP-unv**: could not be verified; removed.

| # | Original entry | Status | Action / correct data |
|---|---|---|---|
| 1 | Bishop, "Manual Pages for the RIACS Auditing System", RIACS 1987 | DROP-unv | Exact title not found. Replaced by Bishop, "Auditing Files on a Network of UNIX Machines", USENIX UNIX Security Workshop 1988. |
| 2 | Kim & Spafford, Tripwire, CCS '94, pp. 18–29 | OK (pages unconfirmed) | Kept without page numbers. Also exists as Purdue TR CSD-TR-93-071. |
| 3 | Satılmış, Akleylek, Tok, IEEE Access 12:27237–27266, 2024 | OK | DOI 10.1109/ACCESS.2024.3367004 added. |
| 4 | Rakine et al., IEEE Access 2025 | OK | DOI 10.1109/ACCESS.2025.3579990. |
| 5 | Almohri, "Alohomora…", *Network* 5(4):51, 2025 | DROP-irr | Paper is about workflow authentication. It does not support "configuration lag causes FIM blind spots". |
| 6 | Schaltegger et al., J. Risk Research 28(8):843–854, 2025 | DROP-irr | Human-factors risk research; not evidence for FIM configuration gaps. |
| 7 | Iyengar et al., chapter "Digital Forensics: Tools, Techniques, and Methodologies", Springer 2025 | DROP-irr | The book exists (DOI 10.1007/978-3-031-89327-8). Chapter authorship is unconfirmed and it is not about real-time FIM. |
| 8 | Li et al., BiLSTM+CNN archival integrity, Egyptian Informatics J. 29:100597, 2025 | DROP-unv | Not found; DOI suffix not resolvable in search. |
| 9 | Wazuh documentation | FIX | Now cites the specific pages and the v4.14.1 source files that support each claim. |
| 10 | Andronache, Vulpe, Burileanu, SAMI 2025 | DROP-unv | No proceedings record found. Only a thesis reference list cites it. |
| 11 | Sutanto & Rakhman, JAIC 9(5):2783–2790, 2025 | FIX | Full names Achmad Sutanto, Arif Rakhman; DOI 10.30871/jaic.v9i5.10404. |
| 12 | Vergari, PhD dissertation, PoliTo 2025 | FIX→DROP-irr | It is an **MSc** thesis (Cosimo Vergari, 2025), and it is not needed for any claim. |
| 13 | Dora & Hluchý, ISDFS 2025 | DROP-unv | Not found. |
| 14 | Sulaiman & Hilmi, IJSET 5(2):99–109, 2024 | FIX | Authors are **Noor Suhana Sulaiman and Muhammad Afiq Hilmi Mohd Farid**. Verified from the PDF. |
| 15 | Kurniawan & Triayudi, JOIN 9(2):276–285, 2024 | OK | DOI 10.15575/join.v9i2.1326. |
| 16 | Pinheiro et al., IEEE Access 8:189735–189748, 2020 | FIX | Correct pages **198548–198579**; DOI 10.1109/ACCESS.2020.3035271. |
| 17 | Pinheiro et al., "Trust-based protocol…", FGCS 64:1–12, 2016 | DROP-unv | Not found in FGCS. Replaced by the verified Pinheiro et al., *Sensors* 18(3):753, 2018. |
| 18 | Wang, Huang, Wen, IMCCC 2012 | DROP-unv | Not found. A 2009 Chinese-language paper by similar authors exists; not substituted. |
| 19 | Kim, Kim, Eom, NOPFIT, 2010, pp. 335–338 | OK (pages unconfirmed) | Kept without pages. |
| 20 | Shi, Li, Cui, Ouyang, Vanguard, IEEE Access 6:38567–38577, 2018 | OK | IEEE Xplore 8398204. |
| 21 | Jin et al., CAMWA 60(2):256–266, 2010 | OK | DOI 10.1016/j.camwa.2010.01.007. |
| 22 | Al-Muntaser, Mohamed, Tuama, IJACSA 14(6), 2023 | OK | Verified from the PDF; first page 326. |
| 23 | Kohlbrenner et al., CCS '17 poster, pp. 2523–2525 | OK | DOI 10.1145/3133956.3138841. |
| 24 | Chamkar et al., JCP 5(2):34, 2025 | OK | Full author list: Chamkar, Zaydi, Maleh, Gherabi; DOI 10.3390/jcp5020034. |
| 25 | Ismail et al., Sensors 25(3):870, 2025 | OK | DOI 10.3390/s25030870. |

**Added (verified):**
- Patil et al., I3FS (LISA '04, pp. 67–78).
- Quynh & Takefuji, XenFIT (ASIACCS '07, DOI 10.1145/1229285.1229313).
- Abdullah et al., dynamic FIM through security classification (IJNCAA 1(3):766–779, 2011).
- Wowiling et al., adaptive FIM for containers with OSSEC (JAIC 9(5):2764–2774, 2025, DOI 10.30871/jaic.v9i5.10006).
- Linux `inotify(7)` and Microsoft `ReadDirectoryChangesW` documentation.

**Searched but not added:**
- A USPTO patent ("File integrity monitoring", No. 11,775,639) appears to describe adapting FIM rules to new directories. Its text could not be extracted (scanned images), so it is **not cited**. It should be checked on Google Patents before submission, because it may limit the novelty claim.

Citation keys in `manuscript/references.bib` now carry the actual publication year.
