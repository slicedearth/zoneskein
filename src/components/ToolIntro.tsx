interface ToolIntroProps {
  readonly children?: React.ReactNode;
  readonly title: string;
}

export function ToolIntro({ children, title }: ToolIntroProps) {
  return (
    <header className="tool-intro">
      <h1>{title}</h1>
      {children && <p className="lede">{children}</p>}
    </header>
  );
}
