import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { pageRange, pagesConflict, matchPublication, setJevKey, PAGES_OVERRIDE_TITLE_SIMILARITY, titleSimilarity } from '../src/openalexMatcher';
import { citationLine, JEV_URL, resetJevPause } from '../src/sameWork';
import { parsePublicationsJson } from '../src/parseClaudeResponse';

// oxjob #4529 (ZD 31821): a CV entry was matched to a different work by the same author with a similar title, in
// another venue on other pages. The entry's venue and pages now reach Jev, and a result whose pages can't be the
// entry's isn't offered at all (unless its title is near-identical).

describe('pageRange', () => {
  it.each([
    ['129-146', [129, 146]],
    ['129–146', [129, 146]],
    ['pp. 129-146', [129, 146]],
    ['p. 134', [134, 134]],
    ['134', [134, 134]],
    [' 60 - 80 ', [60, 80]],
    ['págs. 33-48', [33, 48]],
    ['1129-46', [1129, 1146]],
    ['S. 12-19', [12, 19]],
    ['pp 129-146', [129, 146]],
    ['12345-12350', [12345, 12350]],
    ['1105-09', [1105, 1109]],
    ['9999', [9999, 9999]],
  ])('reads %j', (text, want) => {
    expect(pageRange(text)).toEqual(want);
  });

  it.each([['e0012'], ['xii-xv'], ['12-19, 22-30'], ['146-129'], [''], [null], [undefined], [{}], ['art. 5']])(
    'leaves %j alone',
    (text) => {
      expect(pageRange(text)).toBeNull();
    }
  );

  it.each([['S134'], ['P04012'], ['p134'], ['pp129-146']])('needs a dot or space after the prefix: %j', (text) => {
    expect(pageRange(text)).toBeNull();
  });

  it.each([['0'], ['0-5'], ['120-0'], ['045001'], ['12-013'], ['1298-05'], ['12345'], ['p. 104501'], [12345]])(
    'reads no page in %j (zero, a leading zero, or an article number)',
    (text) => {
      expect(pageRange(text)).toBeNull();
    }
  );
});

const W4240156195 = {
  id: 'https://openalex.org/W4240156195',
  display_name: 'INVASÃO DE DISPOSITIVO INFORMÁTICO: APORTE COM A LEGISLAÇÃO ESPANHOLA',
  publication_year: 2014,
  type: 'article',
  biblio: { volume: '13', issue: null, first_page: '231', last_page: '251' },
  authorships: [{ author: { id: 'https://openalex.org/A5050545856', display_name: 'Bruna De Oliveira da Silva Guesso Scarmanhã' } }],
  primary_location: { source: { display_name: 'Revista Em Tempo' } },
};
const W2581721207 = {
  id: 'https://openalex.org/W2581721207',
  display_name: 'A Proteção do patrimônio genético humano e as informações genéticas contidas nos biobancos',
  publication_year: 2017,
  type: 'article',
  biblio: { volume: '14', issue: '19', first_page: '129', last_page: '146' },
  authorships: [{ author: { id: 'https://openalex.org/A5050545856', display_name: 'Bruna De Oliveira da Silva Guesso Scarmanhã' } }],
  primary_location: { source: { display_name: 'Revista Opinião Jurídica (Fortaleza)' } },
};
const abstract2014 = {
  title: 'O Crime de Invasão de Dispositivo Informático',
  year: 2014,
  authors: 'Scarmanhã, B. O. S. G.; Furlaneto Neto, M.',
  venue: 'IV Congresso de Pesquisa Científica: Inovação, Sustentabilidade, Ética e Cidadania',
  pages: '134',
};
const chapter2018 = {
  title: 'Direito Social à Segurança: a tutela da informação genética armazenada em biobancos',
  year: 2018,
  authors: 'Scarmanhã, B. O. S. G.',
  venue: 'Direitos Sociais e Políticas Públicas',
  pages: '33-48',
};

describe('pagesConflict', () => {
  it('sees ZD 31821: p. 134 is not pp. 231-251, and pp. 33-48 is not pp. 129-146', () => {
    expect(pagesConflict(abstract2014, W4240156195)).toBe(true);
    expect(pagesConflict(chapter2018, W2581721207)).toBe(true);
  });

  it('lets ranges that meet pass, and says nothing when either side has no plain pages', () => {
    expect(pagesConflict({ title: 't', pages: '140' }, W2581721207)).toBe(false);
    expect(pagesConflict({ title: 't', pages: '120-130' }, W2581721207)).toBe(false);
    expect(pagesConflict({ title: 't' }, W2581721207)).toBe(false);
    expect(pagesConflict({ title: 't', pages: 'e12' }, W2581721207)).toBe(false);
    expect(pagesConflict({ title: 't', pages: '12' }, { biblio: { first_page: 'e0012', last_page: null } })).toBe(false);
    expect(pagesConflict({ title: 't', pages: '12' }, { biblio: { first_page: null, last_page: null } })).toBe(false);
    expect(pagesConflict({ title: 't', pages: '12' }, {})).toBe(false);
    expect(pagesConflict({ title: 't', pages: '12' }, { biblio: { first_page: '15', last_page: null } })).toBe(true);
  });

  it('leaves the end open when the work has no last page', () => {
    expect(pagesConflict({ title: 't', pages: '134' }, { biblio: { first_page: '129', last_page: null } })).toBe(false);
    expect(pagesConflict({ title: 't', pages: '120-130' }, { biblio: { first_page: '129', last_page: '' } })).toBe(false);
  });

  it('says nothing when the work has an article number for a page', () => {
    for (const biblio of [
      { first_page: '045001', last_page: null },
      { first_page: '45001', last_page: null },
      { first_page: '45001', last_page: '45001' },
      { first_page: '0', last_page: '9' },
    ]) {
      expect(pagesConflict({ title: 't', pages: '12' }, { biblio })).toBe(false);
    }
    expect(pagesConflict({ title: 't', pages: '12' }, { biblio: { first_page: '12345', last_page: '12350' } })).toBe(true);
  });
});

describe('the CV line Jev reads', () => {
  it('carries the venue and pages when the CV gave them', () => {
    expect(citationLine(abstract2014, 2014)).toBe(
      'Scarmanhã, B. O. S. G.; Furlaneto Neto, M. (2014) O Crime de Invasão de Dispositivo Informático. IV Congresso de Pesquisa Científica: Inovação, Sustentabilidade, Ética e Cidadania, 134.'
    );
    expect(citationLine({ title: 'A title', pages: 'pp. 1-9' }, null)).toBe('A title. pp. 1-9.');
    expect(citationLine({ title: 'A title', venue: 'Nature.' }, 2001)).toBe('(2001) A title. Nature.');
  });
});

describe('parsePublicationsJson, venue and pages', () => {
  it('keeps them as trimmed strings, a whole-number page as text, and leaves out anything else', () => {
    const out = parsePublicationsJson(JSON.stringify([
      { title: 'A', venue: '  Revista   Em Tempo ', pages: '231-251' },
      { title: 'B', venue: 7, pages: 134 },
      { title: 'C', venue: '', pages: 1.5 },
      { title: 'D', venue: 'x'.repeat(500), pages: ['1', '2'] },
    ]));
    expect(out[0]).toMatchObject({ venue: 'Revista Em Tempo', pages: '231-251' });
    expect(out[1].pages).toBe('134');
    expect('venue' in out[1]).toBe(false);
    expect('venue' in out[2] || 'pages' in out[2]).toBe(false);
    expect(out[3].venue).toHaveLength(300);
    expect('pages' in out[3]).toBe(false);
  });
});

/** Stub fetch: every OpenAlex search answers `results`; Jev answers `jevChoice` at p 0.9 and records what it was shown. */
function stub(results: any[], jevChoice: string | null) {
  const shown: string[][] = [];
  vi.stubGlobal('fetch', vi.fn(async (u: string, init?: any) => {
    if (u === JEV_URL) {
      const body = JSON.parse(init.body);
      shown.push(body.state.candidates.map((c: any) => c.title));
      const choice = jevChoice === null ? 'none' : `c${body.state.candidates.findIndex((c: any) => c.title === jevChoice) + 1}`;
      return new Response(JSON.stringify({ answers: { cited_work: { probabilities: { [choice]: 0.9, unknown: 0.1 } } } }), { status: 200 });
    }
    return new Response(JSON.stringify({ results }), { status: 200 });
  }));
  return shown;
}

describe('matchPublication on ZD 31821', () => {
  beforeEach(() => { resetJevPause(); vi.spyOn(console, 'log').mockImplementation(() => {}); });
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); setJevKey(undefined); });

  it('never shows Jev the author\'s article on other pages, so her abstract lands in Not found', async () => {
    setJevKey('k');
    const shown = stub([W4240156195], W4240156195.display_name); // Jev would take it, as it did on 1 Jan
    expect(await matchPublication(abstract2014)).toBeNull();
    expect(shown.flat()).not.toContain(W4240156195.display_name);
  });

  it('keeps the old answer when the entry gives no pages', async () => {
    setJevKey('k');
    const { pages, ...noPages } = abstract2014;
    stub([W4240156195], W4240156195.display_name);
    expect((await matchPublication(noPages))?.work.id).toBe(W4240156195.id);
  });

  it('rules it out for the word-overlap fallback too (Jev down)', async () => {
    stub([W2581721207], null);
    expect(await matchPublication(chapter2018)).toBeNull();
    const { pages, ...noPages } = chapter2018;
    expect((await matchPublication(noPages))?.work.id).toBe(W2581721207.id); // what it answered before
  });

  it('keeps a near-identical title on other pages (a typo in either record)', async () => {
    setJevKey('k');
    const same = { ...W2581721207, biblio: { first_page: '229', last_page: '246' } };
    const entry = { title: W2581721207.display_name, year: 2017, pages: '129-146' };
    expect(titleSimilarity(entry.title, same.display_name)).toBeGreaterThanOrEqual(PAGES_OVERRIDE_TITLE_SIMILARITY);
    stub([same], same.display_name);
    expect((await matchPublication(entry))?.work.id).toBe(same.id);
  });

  it.each([
    ['基于深度学习的图像识别方法研究综述', '基于深度学习的图像识别方法研究综述'],
    ['A Protecao do patrimonio genetico humano', 'A Proteção do patrimônio genético humano'],
  ])('keeps the same title in any script, with or without accents: %s', async (cvTitle, oaTitle) => {
    setJevKey('k');
    const work = { ...W2581721207, display_name: oaTitle };
    stub([work], oaTitle);
    expect((await matchPublication({ title: cvTitle, year: 2017, pages: '33-48' }))?.work.id).toBe(work.id);
  });

  it('with Jev down, takes a result on other pages only if the title is the same', async () => {
    const W1176530721 = {
      id: 'https://openalex.org/W1176530721',
      display_name: 'O novo crime de invasão de dispositivo informático',
      publication_year: 2015,
      biblio: { first_page: '69', last_page: '87' },
    };
    stub([W1176530721], null);
    expect(await matchPublication({ ...abstract2014, pages: 'p. 134' })).toBeNull();

    // One word more in a long title: near-identical, so Jev may choose it, but word overlap may not.
    const entry = { title: W2581721207.display_name, year: 2017, pages: '33-48' };
    const longer = { ...W2581721207, display_name: `Novo: ${entry.title}` };
    stub([longer], null);
    expect(await matchPublication(entry)).toBeNull();
    setJevKey('k');
    stub([longer], longer.display_name);
    expect((await matchPublication(entry))?.work.id).toBe(longer.id);

    setJevKey(undefined);
    stub([W2581721207], null);
    expect(await matchPublication({ ...entry, title: entry.title.toUpperCase() })).toMatchObject({
      matcher: 'heuristic',
      work: { id: W2581721207.id },
    });
  });

  it('reads through HTML tags in the OpenAlex title, with Jev and without', async () => {
    const biblio = { first_page: '129', last_page: '136' };
    const tagged = { ...W2581721207, display_name: 'Effects of CO<sub>2</sub> on <i>Quercus</i> growth', biblio };
    const entry = { title: 'Effects of CO2 on Quercus growth', year: 2017, pages: '1-8' };
    stub([tagged], null);
    expect((await matchPublication(entry))?.work.id).toBe(tagged.id); // Jev down: the folded titles are equal
    setJevKey('k');
    resetJevPause();
    stub([tagged], tagged.display_name);
    expect((await matchPublication(entry))?.work.id).toBe(tagged.id);
  });
});
