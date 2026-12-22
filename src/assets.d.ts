/// Ассеты Vite (иконки и т.п.) импортируются как URL-строки.
declare module "*.png" {
  const src: string;
  export default src;
}
