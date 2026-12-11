# Contribuir

Pull requests precisam de revisão de outra pessoa. A aprovação de quem abriu o PR não conta.

1. Abra o PR com o template preenchido.
2. Espere o workflow `ci` ficar verde: tipos, lint, testes e `npm audit`.
3. Peça review. Não aprove o próprio PR.
4. Descreva como desfazer o deploy se a mudança quebrar produção. O procedimento está em `docs/DEPLOYMENT.md`.

Quando o repositório existir no GitHub, proteja o branch `main`:

- exigir pull request antes do merge
- exigir 1 aprovação
- exigir que o CI passe
- desligar "Allow force pushes"

O arquivo `.github/CODEOWNERS` precisa do login de quem revisa. A linha está comentada de propósito até esse login existir.
