/** Motion language for the console. One easing family, short durations:
 *  enter is a confident expo-out, exit is quicker than enter, and nothing
 *  waits on an animation before a security action can proceed. */
export const EASE_OUT = [0.16, 1, 0.3, 1] as const;
export const EASE_IN_OUT = [0.76, 0, 0.24, 1] as const;

export const DUR = { fast: 0.18, base: 0.42, slow: 0.7 } as const;
