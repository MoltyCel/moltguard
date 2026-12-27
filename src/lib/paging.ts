// How much of a list a caller gets: docs/invariants/list-paging-bounds.md.
// The three take the text from the query as it came. NaN is not >= min, so text
// gives the default like a value below the minimum.

function within(text: string | undefined, min: number, max: number, fallback: number): number {
  const asked = parseInt(text ?? '', 10);
  return asked >= min ? Math.min(asked, max) : fallback;
}

/** 1 to 100, 20 by default. */
export const pageLimit = (text: string | undefined): number => within(text, 1, 100, 20);

/** From 0, the default. */
export const pageOffset = (text: string | undefined): number => within(text, 0, Number.MAX_SAFE_INTEGER, 0);

/** From 1, the default. The largest page times the largest limit is still a bigint. */
export const pageNumber = (text: string | undefined): number => within(text, 1, Number.MAX_SAFE_INTEGER, 1);
