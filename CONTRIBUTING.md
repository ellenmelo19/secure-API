# Como contribuir

Regra de ouro: **ninguém aprova o próprio PR**. Precisa de outra pessoa olhando.

1. Abre o PR com o template preenchido.
2. Espera o workflow `ci` ficar verde (tipos, lint, testes e `npm audit`).
3. Pede review. Não aperta “approve” no teu próprio PR.
4. Conta como desfazer o deploy se a mudança quebrar produção. O passo a passo está em `docs/DEPLOYMENT.md`.

No GitHub, protege o branch `main`:

- exigir pull request antes do merge
- exigir pelo menos 1 aprovação
- exigir CI verde
- desligar force push

O arquivo `.github/CODEOWNERS` precisa do login de quem revisa. A linha está comentada de propósito até esse login existir.
