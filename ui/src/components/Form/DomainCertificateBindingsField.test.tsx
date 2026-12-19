import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Formik } from "formik";
import { afterEach, expect, it, vi } from "vitest";
import { DomainCertificateBindingsField } from "./DomainCertificateBindingsField";

vi.mock("src/hooks", () => ({
	useCertificates: () => ({
		data: ["nas.example.org", "*.example.org", "other.example.net"].map((domain, index) => ({
			id: index + 1,
			domainNames: [domain],
			niceName: domain,
			meta: { signMethod: "DNS-01", credentialId: "saved" },
		})),
	}),
}));
vi.mock("src/components", () => ({ certificateProvider: () => "letsencrypt", certificateProviderText: () => "LE" }));
vi.mock("src/locale", () => ({ intl: {}, formatDateTime: String }));
afterEach(cleanup);

function show(domain: string) {
	render(
		<Formik
			initialValues={{ domainNames: [domain], sslForced: false, certificateId: 0, meta: {} }}
			onSubmit={() => {}}
		>
			{({ values }) => (
				<>
					<DomainCertificateBindingsField />
					<output>{JSON.stringify(values)}</output>
				</>
			)}
		</Formik>,
	);
	return screen.getByRole("combobox");
}

it("enables HTTPS only on selection and retains the DNS credential for renewal", async () => {
	const select = show("nas.example.org");
	expect(screen.getByRole("status").textContent).toContain('"sslForced":false');
	expect(screen.queryByText(/other.example.net/)).toBeNull();
	fireEvent.change(select, { target: { value: "1" } });
	await waitFor(() => {
		const state = JSON.parse(screen.getByRole("status").textContent || "{}");
		expect(state).toMatchObject({
			sslForced: true,
			certificateId: -1,
			meta: {
				certificateBindings: [
					{
						domain: "nas.example.org",
						mode: "selected",
						credentialId: "saved",
						challengePref: "dns",
						certificateId: 1,
					},
				],
			},
		});
	});
});

it("matches an identical wildcard, but never covers a deeper hostname", () => {
	show("*.example.org");
	expect(screen.getByRole("option", { name: /\*\.example\.org/ })).toBeTruthy();
	cleanup();
	render(
		<Formik initialValues={{ domainNames: ["child.nas.example.org"] }} onSubmit={() => {}}>
			<DomainCertificateBindingsField />
		</Formik>,
	);
	expect(screen.queryByRole("combobox")).toBeNull();
});
