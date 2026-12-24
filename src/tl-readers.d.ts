/** The reader of every constructor made so far, by its id. */
export const readers: Record<number, unknown>;
/** Make the readers that share a group with this constructor. */
export function loadReader(id: number): void;
