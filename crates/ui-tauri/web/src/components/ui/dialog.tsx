import type { ReactNode } from "react";
import { Dialog as Primitive } from "radix-ui";
import { Icon } from "../../icons";

/** A window over the page: centred, or a sheet along the right edge. */
export function Dialog({
  open,
  onClose,
  title,
  lead,
  children,
  footer,
  sheet = false,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  /** Drawn left of the title, such as a logo. */
  lead?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  sheet?: boolean;
}) {
  return (
    <Primitive.Root open={open} onOpenChange={(next) => !next && onClose()}>
      <Primitive.Portal>
        <Primitive.Overlay className="overlay" />
        <Primitive.Content
          className={sheet ? "dialog sheet" : "dialog modal"}
          aria-describedby={undefined}
        >
          <header>
            {lead}
            <Primitive.Title>{title}</Primitive.Title>
            <Primitive.Close className="icon-button" aria-label="Close">
              <Icon name="close" />
            </Primitive.Close>
          </header>
          <div className="dialog-body">{children}</div>
          {footer && <footer>{footer}</footer>}
        </Primitive.Content>
      </Primitive.Portal>
    </Primitive.Root>
  );
}
