import { ToolIntro } from '../components/ToolIntro';
export function AboutPage() {
  return (
    <div className="tool-page about-page">
      <ToolIntro title="About ZoneSkein">
        A DNS workbench for looking up records, checking policies and planning changes.
      </ToolIntro>
      <section className="prose-section" aria-labelledby="capabilities-title">
        <h2 id="capabilities-title">Start with a question</h2>
        <ul>
          <li>
            <a href="/lookup/">What records does a resolver see?</a> Compare answers or open
            response details for the original codes and flags.
          </li>
          <li>
            <a href="/dnssec/">Can I validate this answer?</a> Check a DNSSEC chain or replay
            saved packets offline.
          </li>
          <li>
            <a href="/diff/">What would this change?</a> Compare two sets of records, then check
            a changed record against live resolvers.
          </li>
        </ul>
        <p>
          A recursive answer is one resolver’s observation at one time. It does not establish
          worldwide propagation.
        </p>
      </section>
      <section className="prose-section" id="privacy">
        <h2>Where data goes</h2>
        <p>
          Live lookups send the name and record type to the resolver you select. If a direct
          Quad9 request fails to connect, its compatibility request goes through Netlify. Local
          file tools do not upload their inputs.
        </p>
        <p>
          Queries are not saved by default. You can enable snapshots in this browser. See{' '}
          <a href="/privacy/">Privacy</a> for the details.
        </p>
      </section>
      <section className="prose-section" id="legal">
        <h2>Source and terms</h2>
        <p>
          Read the <a href="/licence/">AGPL licence</a>,{' '}
          <a href="/terms/">hosted service terms</a>,{' '}
          <a href="/third-party-notices/">dependency notices</a> or{' '}
          <a href="/trademarks/">trade-mark notice</a>. The <a href="/source/">source guide</a>{' '}
          includes a download and checksum for this build.
        </p>
      </section>
    </div>
  );
}
