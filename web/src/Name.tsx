/** A person's name from their certificate, and whether it's a professional one. */
type Named = { name: string | null; pseudonym: string | null };

/** As plain text, for menus. */
export function nameText({ name, pseudonym }: Named, fallback = "—") {
  if (!pseudonym) return name ?? fallback;
  return `${name && name !== pseudonym ? `${name}, ` : ""}${pseudonym} (professional name)`;
}

export function Name({ name, pseudonym, fallback = "—" }: Named & { fallback?: string }) {
  if (!pseudonym) return <>{name ?? fallback}</>;
  return (
    <>
      {name && name !== pseudonym && `${name}, `}
      {pseudonym}{" "}
      <span className="badge none" title="A stage name, pen name or other pseudonym. It isn't a legal name.">
        professional name
      </span>
    </>
  );
}
